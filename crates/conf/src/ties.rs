//! 找出"打平"的静态路由:同一张表、同一前缀、同优先级,来自不同的静态协议。
//!
//! 谁当选只取决于声明次序,多半是配置写重了,启动和重配置时要提醒。

use crate::{Config, ProtoKind, FILTER_ACCEPT, FILTER_REJECT};
use rbird_core::{Net, NetType, TableId};
use std::collections::HashMap;
use std::sync::Arc;

/// 一组打平的路由。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Tie {
    pub table: Arc<str>,
    pub net: Net,
    pub preference: u16,
    /// 有关的全部协议,按声明次序;排第一的当选。
    pub protos: Vec<Arc<str>>,
    /// 单凭配置就能断定。为假时只是可能:有协议用了入方向过滤器(可能改优先级,也可能拒绝),
    /// 或者路由的附加语句会改优先级。
    pub certain: bool,
}

/// 停用的协议、入方向全拒绝的不算。结果按第一次出现的次序。每条路由只看一遍。
pub fn static_ties(cfg: &Config) -> Vec<Tie> {
    type Key = (TableId, Net, u16);
    // 值是第几个协议、能不能断定;绝大多数前缀只出现一次,第二次出现才建一组
    let mut first: HashMap<Key, (usize, bool)> = HashMap::new();
    let mut group: HashMap<Key, usize> = HashMap::new();
    let mut ties: Vec<(Key, Vec<usize>, bool)> = Vec::new();
    for (i, p) in cfg.protos.iter().enumerate() {
        let (ProtoKind::Static(s), Some(c)) = (&p.kind, p.channels.first()) else {
            continue;
        };
        // ROA、ASPA 表里同一个键的几条是并存的,不选路
        let roa = matches!(c.net_type, NetType::Roa4 | NetType::Roa6 | NetType::Aspa);
        if p.disabled || roa || c.in_filter == FILTER_REJECT {
            continue;
        }
        for r in &s.routes {
            let key = (c.table, r.net, c.preference);
            let certain = c.in_filter == FILTER_ACCEPT
                && r.cmds.is_none_or(|f| !cfg.program.sets_preference(f));
            let Some(&(j, sure)) = first.get(&key) else {
                first.insert(key, (i, certain));
                continue;
            };
            let at = match group.get(&key) {
                Some(at) => *at,
                None if i == j => continue, // 同一个协议里写了两遍
                None => {
                    ties.push((key, vec![j], sure));
                    group.insert(key, ties.len() - 1);
                    ties.len() - 1
                }
            };
            let t = &mut ties[at];
            if t.1.last() != Some(&i) {
                t.1.push(i);
            }
            t.2 &= certain;
        }
    }
    let name = |id: TableId| cfg.tables.iter().find(|t| t.id == id).map(|t| &*t.name);
    ties.into_iter()
        .map(|((table, net, preference), protos, certain)| Tie {
            table: name(table).unwrap_or("?").into(),
            net,
            preference,
            protos: protos
                .iter()
                .map(|i| (*cfg.protos[*i].name).into())
                .collect(),
            certain,
        })
        .collect()
}
