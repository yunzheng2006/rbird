//! 协议实例(占位,实现随后补上;方法签名已定)。

use crate::api::*;
use crate::config::{Limits, OspfConfig};
use rbird_core::time::BTime;
use rbird_core::Net;
use std::collections::VecDeque;
use std::sync::Arc;

pub struct Ospf {
    cf: Arc<OspfConfig>,
    out: VecDeque<Output>,
}

impl Ospf {
    pub fn new(cf: Arc<OspfConfig>, _limits: Limits, _seed: u64, _now: BTime) -> Self {
        Ospf {
            cf,
            out: VecDeque::new(),
        }
    }
    pub fn config(&self) -> &Arc<OspfConfig> {
        &self.cf
    }
    pub fn set_wall_base(&mut self, _base: i64) {}
    pub fn handle(&mut self, _now: BTime, _i: Input) {}
    pub fn rx(&mut self, _now: BTime, _r: Rx<'_>) {}
    pub fn poll(&mut self, _now: BTime) {}
    pub fn next_deadline(&self) -> Option<BTime> {
        None
    }
    pub fn pop_output(&mut self) -> Option<Output> {
        self.out.pop_front()
    }
    pub fn recycle(&mut self, _buf: Vec<u8>) {}
    pub fn next_route(&mut self) -> Option<(Net, Option<OspfRoute>)> {
        None
    }
    pub fn accepts_export(&self) -> bool {
        true
    }
    pub fn reconfigure(&mut self, _now: BTime, _new: Arc<OspfConfig>) -> bool {
        false
    }
    pub fn reload_routes(&mut self, _now: BTime) {}
    pub fn shutdown(&mut self, _now: BTime) {}
}
