//! 可执行的过滤器:把 [`rbird_conf`] 编译好的字节码包装成 [`RouteFilter`]。
//!
//! ```ignore
//! let cfg = rbird_conf::parse("/etc/bird/bird.conf")?;
//! let f = rbird_filter::compile_with(&cfg, channel.in_filter, env);
//! match f.run(&ctx, &mut route) { … }
//! ```

pub use rbird_conf::lang::env::{FilterEnv, LogClass, Roa};
use rbird_conf::lang::exec::{self, Host};
use rbird_conf::lang::program::Program;
use rbird_conf::{Config, FILTER_ACCEPT, FILTER_REJECT};
use rbird_core::{FilterCtx, FilterId, Route, RouteFilter, Verdict};
use std::any::Any;
use std::sync::Arc;

/// 不带运行环境的过滤器:只用到路由本身的都能跑;
/// 用到接口名、`gw` 赋值、`roa_check` 的会得到运行时错误。正式运行用 [`compile_with`]。
pub fn compile(cfg: &Config, id: FilterId) -> Arc<dyn RouteFilter> {
    compile_program(&cfg.program, id, None)
}

pub fn compile_with(cfg: &Config, id: FilterId, env: Arc<dyn FilterEnv>) -> Arc<dyn RouteFilter> {
    compile_program(&cfg.program, id, Some(env))
}

/// 给控制口的临时过滤器用(见 [`rbird_conf::cli::parse_filter`])。
pub fn compile_program(
    prog: &Arc<Program>,
    id: FilterId,
    env: Option<Arc<dyn FilterEnv>>,
) -> Arc<dyn RouteFilter> {
    Arc::new(CompiledFilter {
        prog: prog.clone(),
        id,
        env,
        verbose: true,
    })
}

pub struct CompiledFilter {
    prog: Arc<Program>,
    id: FilterId,
    env: Option<Arc<dyn FilterEnv>>,
    verbose: bool,
}

impl CompiledFilter {
    /// 不打印也不记运行时错误(BIRD 的 `FF_SILENT`,`show route` 等只读场合用)。
    pub fn silent(&self) -> Arc<dyn RouteFilter> {
        Arc::new(CompiledFilter {
            prog: self.prog.clone(),
            id: self.id,
            env: self.env.clone(),
            verbose: false,
        })
    }
    pub fn id(&self) -> FilterId {
        self.id
    }
}

impl RouteFilter for CompiledFilter {
    fn run(&self, _ctx: &FilterCtx, route: &mut Route) -> Verdict {
        match self.id {
            FILTER_ACCEPT => return Verdict::Accept,
            FILTER_REJECT => return Verdict::Reject,
            _ => {}
        }
        let host = Host {
            prog: &self.prog,
            env: self.env.as_deref(),
            verbose: self.verbose,
        };
        let (v, ch) = exec::run(host, self.id, route);
        if let Some(ch) = ch {
            if let Some(a) = ch.attrs {
                route.attrs = Arc::new(a);
            }
            if let Some(p) = ch.preference {
                route.preference = p;
            }
        }
        v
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
}
