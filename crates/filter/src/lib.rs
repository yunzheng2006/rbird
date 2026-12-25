//! 可执行的过滤器:把 [`rbird_conf`] 编译好的字节码包装成 [`RouteFilter`]。
//!
//! ```ignore
//! rbird_filter::set_logger(|class, msg| …);          // 启动时一次
//! let cfg = rbird_conf::parse("/etc/bird/bird.conf")?;
//! let f = rbird_filter::compile(&cfg, channel.in_filter);
//! match f.run(&ctx, &mut route) { … }                // 接口、邻居、ROA 从 ctx.env 取
//! ```

pub use rbird_conf::lang::env::LogClass;
use rbird_conf::lang::env::Sink;
use rbird_conf::lang::exec::{self, Host};
use rbird_conf::lang::program::Program;
use rbird_conf::{Config, FILTER_ACCEPT, FILTER_REJECT};
use rbird_core::{Clue, FilterCtx, FilterId, Route, RouteFilter, RtsSource, TableId, Verdict};
use std::any::Any;
use std::sync::{Arc, OnceLock};

type Logger = fn(LogClass, &str);
static LOGGER: OnceLock<Logger> = OnceLock::new();

/// `print` 和运行时错误的去处,进程启动时设一次。会在工作线程里调用,不得阻塞。
/// BIRD 对运行时错误限速(每秒 1 条,突发 5 条),由实现方照做。
pub fn set_logger(f: Logger) {
    let _ = LOGGER.set(f);
}

struct Global;
impl Sink for Global {
    fn log(&self, class: LogClass, msg: &str) {
        if let Some(f) = LOGGER.get() {
            f(class, msg);
        }
    }
}

/// 取出配置里的一个过滤器。代码是共用的,重复调用不费事。
pub fn compile(cfg: &Config, id: FilterId) -> Arc<dyn RouteFilter> {
    compile_program(&cfg.program, id)
}

/// 控制口的临时过滤器用(见 [`rbird_conf::cli::parse_filter`])。
pub fn compile_program(prog: &Arc<Program>, id: FilterId) -> Arc<dyn RouteFilter> {
    Arc::new(CompiledFilter {
        prog: prog.clone(),
        id,
        roa: prog.roa_tables(id),
    })
}

pub struct CompiledFilter {
    prog: Arc<Program>,
    id: FilterId,
    roa: Vec<TableId>,
}

impl CompiledFilter {
    pub fn id(&self) -> FilterId {
        self.id
    }
}

impl RouteFilter for CompiledFilter {
    fn run(&self, ctx: &FilterCtx<'_>, route: &mut Route) -> Verdict {
        match self.id {
            FILTER_ACCEPT => {
                #[cfg(feature = "eval-count")]
                rbird_conf::lang::eval_count::count_trivial();
                return Verdict::Accept;
            }
            FILTER_REJECT => {
                #[cfg(feature = "eval-count")]
                rbird_conf::lang::eval_count::count_trivial();
                return Verdict::Reject;
            }
            _ => {}
        }
        let host = Host {
            prog: &self.prog,
            env: Some(ctx.env),
            sink: &Global,
            verbose: !ctx.silent,
        };
        exec::run(host, self.id, route)
    }

    fn same(&self, other: &dyn RouteFilter) -> bool {
        other
            .as_any()
            .downcast_ref::<CompiledFilter>()
            .is_some_and(|o| self.prog.filter_same(self.id, &o.prog, o.id))
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn name(&self) -> &str {
        match self.id {
            FILTER_ACCEPT => "ACCEPT",
            FILTER_REJECT => "REJECT",
            id => match self.prog.filter(id) {
                Some((_, u)) => u.name.as_deref().unwrap_or("(unnamed)"),
                None => "(unnamed)",
            },
        }
    }

    fn roa_tables(&self) -> &[TableId] {
        &self.roa
    }

    fn clues(&self, v6: bool) -> Option<Vec<Clue>> {
        match self.id {
            FILTER_ACCEPT => None,
            FILTER_REJECT => Some(Vec::new()),
            id => self.prog.clues(id, v6),
        }
    }

    fn rejects_source(&self, s: RtsSource) -> bool {
        match self.id {
            FILTER_ACCEPT => false,
            FILTER_REJECT => true,
            id => self.prog.rejects_source(id, s),
        }
    }
}
