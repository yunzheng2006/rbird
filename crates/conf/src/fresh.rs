//! 找出"官方有时会发、我们不发"的 BGP 属性赋值。
//!
//! `bgp_med` 和 `bgp_next_hop` 只有在导出过滤器里刚设过,发给外部邻居时才算数。
//! BIRD 用一个标记记"刚设过",进表时清掉;但路由没有任何别的扩展属性时会漏清
//! (`filter/f-inst.c` 造的单项列表已标成排好序,`ea_sort()` 就不再整理),于是进表之前设的
//! 也照发。这里不照抄,加载时提醒。
//!
//! 从 BGP、OSPF、内核学来的路由总带着别的属性,在它们的导入过滤器里设,两边结果相同。

use crate::*;
use rbird_core::{AttrCode, FilterId, TableId};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

/// 一处赋值在哪条规则下会不一样。
struct Rule {
    code: AttrCode,
    name: &'static str,
    instead: &'static str,
    /// 这个外部会话的这个通道会不会受影响。
    hit: fn(&BgpConfig, &BgpChannelConfig) -> bool,
}

/// 没有来源会话的路由,只有不挑来源的写法才对它起作用。
fn all(m: NextHopMode) -> bool {
    m == NextHopMode::All
}

const RULES: [Rule; 2] = [
    Rule {
        code: AttrCode::BGP_NEXT_HOP,
        name: "bgp_next_hop",
        instead: "'next hop keep'",
        hit: |_, c| !all(c.next_hop_self) && !all(c.next_hop_keep),
    },
    Rule {
        code: AttrCode::BGP_MED,
        name: "bgp_med",
        instead: "'allow bgp_med'",
        hit: |b, _| !b.allow_med && !b.rs_client,
    },
];

fn is_interior(b: &BgpConfig) -> bool {
    let internal = b.peer_type == Some(PeerType::Internal) || b.remote_as == b.local_as;
    internal || (b.confederation != 0 && b.confederation_member)
}

/// 路由可能怎样在表之间走:每张表经 pipe 能到哪些表。
fn pipes(cfg: &Config) -> HashMap<TableId, Vec<TableId>> {
    let mut to: HashMap<TableId, Vec<TableId>> = HashMap::new();
    for p in &cfg.protos {
        let (ProtoKind::Pipe(x), Some(c)) = (&p.kind, p.channels.first()) else {
            continue;
        };
        for (f, a, b) in [
            (c.out_filter, c.table, x.peer),
            (c.in_filter, x.peer, c.table),
        ] {
            if f != FILTER_REJECT {
                to.entry(a).or_default().push(b);
            }
        }
    }
    to
}

/// 进表之前会执行的过滤器,以及结果进哪张表。
fn sources(cfg: &Config) -> Vec<(&ProtoConfig, FilterId, TableId)> {
    let mut out = Vec::new();
    for p in &cfg.protos {
        let Some(c) = p.channels.first() else {
            continue;
        };
        match &p.kind {
            ProtoKind::Static(s) if c.in_filter != FILTER_REJECT => {
                out.extend(s.routes.iter().filter_map(|r| Some((p, r.cmds?, c.table))));
                out.push((p, c.in_filter, c.table));
            }
            // 每个地址族一个通道
            ProtoKind::Direct(_) => {
                out.extend(p.channels.iter().map(|c| (p, c.in_filter, c.table)))
            }
            ProtoKind::Pipe(x) => {
                out.push((p, c.out_filter, x.peer));
                out.push((p, c.in_filter, c.table));
            }
            _ => {}
        }
    }
    out
}

/// 配置有没有踩到上面说的情形。拿不准会不会导出时照样提醒;停用的协议也算,它随时可能被启用。
pub(crate) fn check(cfg: &Config) -> Vec<Warning> {
    let (to, sources) = (pipes(cfg), sources(cfg));
    // 从一张表出发能到的全部表,含自己
    let mut reach: HashMap<TableId, HashSet<TableId>> = HashMap::new();
    for (_, _, t) in &sources {
        reach.entry(*t).or_insert_with(|| {
            let (mut seen, mut todo) = (HashSet::from([*t]), vec![*t]);
            while let Some(t) = todo.pop() {
                let next = to.get(&t).into_iter().flatten();
                todo.extend(next.copied().filter(|n| seen.insert(*n)));
            }
            seen
        });
    }
    let mut out = Vec::new();
    for r in &RULES {
        // 受影响的会话:导出过滤器自己也设的不算,那正是推荐的写法
        let peers: Vec<(&Arc<str>, TableId)> = cfg
            .protos
            .iter()
            .filter_map(|p| match &p.kind {
                ProtoKind::Bgp(b) if !is_interior(b) => Some((p, b)),
                _ => None,
            })
            .flat_map(|(p, b)| p.channels.iter().map(move |c| (p, b, c)))
            .filter(|(_, b, c)| c.bgp.as_ref().is_some_and(|x| (r.hit)(b, x)))
            .filter(|(_, _, c)| c.out_filter != FILTER_REJECT)
            .filter(|(_, _, c)| cfg.program.assigns(c.out_filter, r.code).is_empty())
            .map(|(p, _, c)| (&p.name, c.table))
            .collect();
        if peers.is_empty() {
            continue;
        }
        // 同一段代码只报一次:第一处的位置,加上还有几处
        let mut groups: Vec<Group> = Vec::new();
        let mut index: HashMap<Arc<str>, usize> = HashMap::new();
        let mut looked: HashMap<FilterId, Vec<Site>> = HashMap::new();
        for (p, f, t) in &sources {
            let sites = looked
                .entry(*f)
                .or_insert_with(|| cfg.program.assigns(*f, r.code));
            let hit = peers.iter().filter(|x| reach[t].contains(&x.1));
            let hit: Vec<&Arc<str>> = hit.map(|x| x.0).collect();
            if hit.is_empty() {
                continue;
            }
            for s in sites {
                let name: Arc<str> = place(cfg, p, *f, s).into();
                let i = *index.entry(name.clone()).or_insert_with(|| {
                    groups.push(Group {
                        name,
                        sites: Vec::new(),
                        seen: HashSet::new(),
                        peers: Vec::new(),
                    });
                    groups.len() - 1
                });
                let g = &mut groups[i];
                if g.seen.insert(s.clone()) {
                    g.sites.push(s.clone());
                }
                for x in &hit {
                    if !g.peers.contains(x) {
                        g.peers.push((*x).clone());
                    }
                }
            }
        }
        for g in groups {
            let s = &g.sites[0];
            let more = match g.sites.len() - 1 {
                0 => String::new(),
                n => format!(" (and {n} more places)"),
            };
            out.push(Warning {
                file: s.file.to_string(),
                line: s.line,
                col: s.col,
                msg: format!(
                    "{} set in {}{more} is not sent to external BGP neighbors in {}, \
                     BIRD sends it when the route has no other attributes; \
                     set it in the export filter or use {}",
                    r.name,
                    g.name,
                    g.peers.join(", "),
                    r.instead
                ),
            });
        }
    }
    out
}

/// 赋值写在哪:匿名的说所在协议;写在被调用的函数里时,连同用它的过滤器一起说。
fn place(cfg: &Config, p: &ProtoConfig, f: FilterId, s: &Site) -> String {
    let filter = cfg.program.filter(f).and_then(|x| x.1.name.as_ref());
    let user = match filter {
        Some(n) => format!("filter '{n}'"),
        None => format!("protocol {}", p.name),
    };
    match &s.unit {
        Some(u) if Some(u) != filter => format!("'{u}' used by {user}"),
        _ => user,
    }
}

struct Group {
    name: Arc<str>,
    sites: Vec<Site>,
    /// `sites` 里已经有的。
    seen: HashSet<Site>,
    peers: Vec<Arc<str>>,
}
