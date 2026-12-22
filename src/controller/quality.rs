//! Path quality per tunnel: the entry of every running link measures it once a minute (`engine::quality_task`,
//! `meter` for AmneziaWG and kernel forwards) and reports {at, n, loss, ping, jit, max} with its status. The
//! controller keeps the last hour of every tunnel (memory only) and judges each over the last 10 minutes,
//! with a margin before a bad tunnel is good again, so a borderline path does not flap.
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};

/// a tunnel is judged over this many seconds of samples
pub const WINDOW: i64 = 600;
/// samples needed in the window before a tunnel is judged (one a minute)
const MIN_SAMPLES: usize = 5;
/// history kept per tunnel
const KEEP: i64 = 3600;
/// bad above these (loss %, jitter ms) ...
pub const BAD_LOSS: f64 = 3.0;
pub const BAD_JIT: f64 = 30.0;
/// ... and good again only below these
const OK_LOSS: f64 = 2.0;
const OK_JIT: f64 = 20.0;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Sample {
    pub at: i64,
    pub loss: f64,
    pub ping: u64,
    pub jit: f64,
    pub max: u64,
}

/// Averages of some samples: loss and jitter are means, ping the median
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Agg {
    pub n: usize,
    pub loss: f64,
    pub ping: u64,
    pub jit: f64,
    pub max: u64,
}

/// The history of every tunnel
#[derive(Default)]
pub struct Quality {
    hist: HashMap<String, VecDeque<Sample>>,
    /// tunnel -> the agent's own time of the last result taken (to know a new result from the same one again)
    seen: HashMap<String, i64>,
    /// tunnel -> judged bad
    bad: HashMap<String, bool>,
}

/// One result as the agent sent it. Numbers that cannot be (not finite, a loss outside 0..100, a jitter of
/// more than a minute) make no sample: one of them would poison every mean after it
pub fn sample_of(q: &Value) -> Option<(i64, Sample)> {
    let at = q["at"].as_i64()?;
    let loss = q["loss"].as_f64()?;
    let jit = q["jit"].as_f64().unwrap_or(0.0);
    if !loss.is_finite()
        || !jit.is_finite()
        || !(0.0..=100.0).contains(&loss)
        || !(0.0..=60_000.0).contains(&jit)
    {
        return None;
    }
    Some((
        at,
        Sample {
            at,
            loss,
            ping: q["ping"].as_u64().unwrap_or(0).min(60_000),
            jit,
            max: q["max"].as_u64().unwrap_or(0).min(60_000),
        },
    ))
}

impl Quality {
    /// Takes the newest result of the tunnels in `live` (tunnel id, its entry's quality) at the controller's
    /// time `t`; tunnels not in `live` are forgotten. A result is new when the agent's time of it changed, and
    /// it is kept with the controller's time (an agent whose clock is off must not lose or freeze results).
    pub fn take(&mut self, live: &[(String, Option<Value>)], t: i64) {
        self.hist.retain(|id, _| live.iter().any(|(x, _)| x == id));
        self.seen.retain(|id, _| live.iter().any(|(x, _)| x == id));
        self.bad.retain(|id, _| live.iter().any(|(x, _)| x == id));
        for (id, q) in live {
            let Some((agent_at, mut s)) = q.as_ref().and_then(sample_of) else {
                continue;
            };
            if self.seen.get(id) == Some(&agent_at) {
                continue;
            }
            self.seen.insert(id.clone(), agent_at);
            s.at = t;
            let v = self.hist.entry(id.clone()).or_default();
            v.push_back(s);
            while v.front().map(|x| t - x.at > KEEP).unwrap_or(false) {
                v.pop_front();
            }
            if let Some(a) = agg(
                &without_a_cut(v.make_contiguous(), t),
                t,
                WINDOW,
                MIN_SAMPLES,
            ) {
                let was = self.bad.get(id).copied().unwrap_or(false);
                self.bad.insert(id.clone(), judge(was, &a));
            }
        }
    }

    /// {window: {n, loss, ping, jit, max} | null, bad: bool | null} of one tunnel at time `t`
    pub fn view(&self, id: &str, t: i64) -> Value {
        let w = self.hist.get(id).and_then(|v| {
            agg(
                &v.iter().copied().collect::<Vec<_>>(),
                t,
                WINDOW,
                MIN_SAMPLES,
            )
        });
        json!({
            "window": w.map(|a| json!({"n": a.n, "loss": a.loss, "ping": a.ping, "jit": a.jit, "max": a.max})),
            "bad": w.and(self.bad.get(id).copied()),
        })
    }
}

/// The window's samples without its one minute that had no answer at all. A restart or an update of one end is a cut,
/// already told as the tunnel being down; as 10 % of loss in the mean it made a good path «bad» for ten minutes. Two
/// such minutes are the path's own.
fn without_a_cut(v: &[Sample], t: i64) -> Vec<Sample> {
    let near = |s: &Sample| t - s.at <= WINDOW;
    let cuts = v.iter().filter(|s| near(s) && s.loss >= 100.0).count();
    v.iter()
        .filter(|s| near(s) && (cuts != 1 || s.loss < 100.0))
        .copied()
        .collect()
}

/// The samples of the last `secs` seconds, averaged (None below `min` samples)
pub fn agg(v: &[Sample], t: i64, secs: i64, min: usize) -> Option<Agg> {
    let w: Vec<&Sample> = v.iter().filter(|s| t - s.at <= secs).collect();
    if w.len() < min.max(1) {
        return None;
    }
    let n = w.len() as f64;
    let mut pings: Vec<u64> = w.iter().map(|s| s.ping).collect();
    pings.sort_unstable();
    Some(Agg {
        n: w.len(),
        loss: round1(w.iter().map(|s| s.loss).sum::<f64>() / n),
        ping: pings[pings.len() / 2],
        jit: round1(w.iter().map(|s| s.jit).sum::<f64>() / n),
        max: w.iter().map(|s| s.max).max().unwrap_or(0),
    })
}

fn round1(x: f64) -> f64 {
    (x * 10.0).round() / 10.0
}

pub fn is_bad(a: &Agg) -> bool {
    a.loss > BAD_LOSS || a.jit > BAD_JIT
}

fn is_good(a: &Agg) -> bool {
    a.loss <= OK_LOSS && a.jit <= OK_JIT
}

/// Bad / good with a margin: in between, the last verdict stays
pub fn judge(was_bad: bool, a: &Agg) -> bool {
    if is_bad(a) {
        true
    } else if is_good(a) {
        false
    } else {
        was_bad
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn q(at: i64, loss: f64, jit: f64) -> Option<Value> {
        Some(json!({"at": at, "n": 20, "loss": loss, "ping": 80, "jit": jit, "max": 120}))
    }

    #[test]
    fn a_tunnel_is_judged_with_a_margin_and_bad_numbers_are_dropped() {
        let mut qu = Quality::default();
        let t0 = 1_000_000;
        // not judged before 5 samples
        for i in 0..4 {
            qu.take(&[("t1".into(), q(i, 0.0, 2.0))], t0 + i * 60);
        }
        assert_eq!(qu.view("t1", t0 + 240)["bad"], Value::Null);
        // the same agent time again is not a new sample
        qu.take(&[("t1".into(), q(3, 50.0, 2.0))], t0 + 250);
        qu.take(&[("t1".into(), q(4, 0.0, 2.0))], t0 + 300);
        assert_eq!(qu.view("t1", t0 + 300)["bad"], json!(false));
        assert_eq!(qu.view("t1", t0 + 300)["window"]["n"], json!(5));
        // impossible numbers make no sample
        qu.take(&[("t1".into(), q(5, f64::NAN, 2.0))], t0 + 360);
        qu.take(&[("t1".into(), q(6, 200.0, 2.0))], t0 + 420);
        assert_eq!(qu.view("t1", t0 + 420)["window"]["n"], json!(5));
        // heavy loss: bad; then between ok and bad: stays bad; clean again: good
        for i in 0..5 {
            qu.take(&[("t1".into(), q(10 + i, 20.0, 2.0))], t0 + 480 + i * 60);
        }
        assert_eq!(qu.view("t1", t0 + 720)["bad"], json!(true));
        // a tunnel that is gone is forgotten
        qu.take(&[], t0 + 800);
        assert_eq!(qu.view("t1", t0 + 800)["window"], Value::Null);
    }

    /// 4.1.1: every update of a server opened a «bad tunnel» alarm: the one minute of its restart counted as loss
    #[test]
    fn one_cut_is_not_a_bad_path_and_two_are() {
        let mut qu = Quality::default();
        let t0 = 2_000_000;
        let mut at = 0;
        let mut take = |qu: &mut Quality, loss: f64| {
            at += 1;
            qu.take(&[("t1".into(), q(at, loss, 1.0))], t0 + at * 60);
            qu.view("t1", t0 + at * 60)
        };
        for _ in 0..6 {
            take(&mut qu, 0.0);
        }
        let v = take(&mut qu, 100.0);
        // the numbers say what was measured; the verdict does not fall for it
        assert_eq!(v["bad"], json!(false));
        assert_eq!(v["window"]["loss"], json!(14.3));
        assert_eq!(take(&mut qu, 0.0)["bad"], json!(false));
        assert_eq!(take(&mut qu, 100.0)["bad"], json!(true));
        // steady loss is judged as before, also beside a cut
        let mut qu = Quality::default();
        for _ in 0..5 {
            take(&mut qu, 5.0);
        }
        assert_eq!(take(&mut qu, 100.0)["bad"], json!(true));
    }

    #[test]
    fn judging_keeps_its_margin() {
        let mid = Agg {
            n: 5,
            loss: 2.5,
            ping: 50,
            jit: 5.0,
            max: 60,
        };
        assert!(judge(true, &mid));
        assert!(!judge(false, &mid));
        let bad = Agg { loss: 3.5, ..mid };
        assert!(judge(false, &bad));
        let good = Agg { loss: 1.0, ..mid };
        assert!(!judge(true, &good));
    }
}
