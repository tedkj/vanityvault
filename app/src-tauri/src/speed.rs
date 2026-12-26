//! Display-only throughput. The actual attempt counter and the card's tuning
//! measurements stay independent of how often the window redraws.
use std::collections::VecDeque;
use std::time::{Duration, Instant};

const WINDOW: Duration = Duration::from_secs(8);
const REFRESH: Duration = Duration::from_secs(1);
const STALE: Duration = Duration::from_secs(2);
const MIN_FOCUS_TIME: Duration = Duration::from_secs(5);

#[derive(Clone, Copy)]
struct Sample {
    at: Instant,
    tried: u64,
    focused: bool,
}

#[derive(Default)]
struct Total {
    keys: u64,
    time: Duration,
}

impl Total {
    fn rate(&self) -> f64 {
        if self.time < MIN_FOCUS_TIME { 0.0 } else { self.keys as f64 / self.time.as_secs_f64() }
    }
}

/// One meter per hunt, restarted on a change of processor or GPU profile.
pub struct Speed {
    gpu: bool,
    samples: VecDeque<Sample>,
    updated: Instant,
    shown: f64,
    focused: Total,
    background: Total,
}

impl Speed {
    pub fn new(gpu: bool, at: Instant, tried: u64, focused: bool) -> Self {
        Self {
            gpu,
            samples: VecDeque::from([Sample { at, tried, focused }]),
            updated: at,
            shown: 0.0,
            focused: Total::default(),
            background: Total::default(),
        }
    }

    /// The card posts one sample per completed batch. Measuring between these
    /// boundaries includes checks and list updates between consecutive batches.
    pub fn record(&mut self, at: Instant, tried: u64, focused: bool) {
        let previous = *self.samples.back().unwrap();
        if tried <= previous.tried {
            return;
        }
        // Omit the interval straddling a focus change. Focus affects telemetry only.
        if previous.focused == focused {
            let total = if focused { &mut self.focused } else { &mut self.background };
            total.keys += tried - previous.tried;
            total.time += at.duration_since(previous.at);
        }
        self.samples.push_back(Sample { at, tried, focused });
        // Retain one boundary just before the cutoff. Never count a partial batch.
        while self.samples.len() > 2 && at.duration_since(self.samples[1].at) >= WINDOW {
            self.samples.pop_front();
        }
    }

    /// Returns speed, processor selection and the two optional comparison rates.
    /// CPU workers only increment the existing counter. Sample it on the UI tick.
    pub fn read(&mut self, now: Instant, tried: u64, focused: bool) -> (f64, bool, [f64; 2]) {
        if !self.gpu {
            self.record(now, tried, focused);
        }
        let last = self.samples.back().unwrap();
        if now.duration_since(last.at) >= STALE {
            self.shown = 0.0;
        } else if now.duration_since(self.updated) >= REFRESH {
            let first = &self.samples[0];
            let elapsed = last.at.duration_since(first.at).as_secs_f64();
            if elapsed > 0.0 {
                self.shown = (last.tried - first.tried) as f64 / elapsed;
                self.updated = now;
            }
        }
        (self.shown, self.gpu, [self.focused.rate(), self.background.rate()])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A steady GPU doing one Maximum batch every 157 ms must not show a
    // different speed depending on where the reporter wakes up.
    #[test]
    fn whole_batches_do_not_alias_against_quarter_second_ticks() {
        let t = Instant::now();
        let mut meter = Speed::new(true, t, 0, true);
        let batch = 24_772_608;
        let mut n = 0;
        for tick in 1..=960 {
            let ms = tick * 250;
            while (n + 1) * 157 <= ms {
                n += 1;
                meter.record(t + Duration::from_millis(n * 157), n * batch, true);
            }
            let (rate, gpu, _) = meter.read(t + Duration::from_millis(ms), n * batch, true);
            assert!(gpu);
            if ms < 1000 {
                assert_eq!(rate, 0.0);
            } else {
                assert!((rate - batch as f64 / 0.157).abs() < 0.001);
            }
        }
        assert!(meter.samples.len() <= 53);
    }

    #[test]
    fn real_slowdowns_show_and_recover_within_the_window() {
        let t = Instant::now();
        let mut meter = Speed::new(true, t, 0, true);
        let mut count = 0;
        for sec in 1..=24 {
            count += if (9..=16).contains(&sec) { 90 } else { 100 };
            let at = t + Duration::from_secs(sec);
            meter.record(at, count, true);
            let (rate, _, _) = meter.read(at, count, true);
            match sec {
                8 | 24 => assert_eq!(rate, 100.0),
                12 | 20 => assert_eq!(rate, 95.0),
                16 => assert_eq!(rate, 90.0),
                _ => {}
            }
        }
    }

    #[test]
    fn unequal_batches_use_elapsed_time_and_report_at_most_once_a_second() {
        let t = Instant::now();
        let mut meter = Speed::new(true, t, 0, true);
        meter.record(t + Duration::from_millis(200), 20, true);
        meter.record(t + Duration::from_secs(1), 60, true);
        assert_eq!(meter.read(t + Duration::from_secs(1), 60, true).0, 60.0);
        meter.record(t + Duration::from_millis(1250), 100, true);
        assert_eq!(meter.read(t + Duration::from_millis(1750), 100, true).0, 60.0);
        assert_eq!(meter.read(t + Duration::from_secs(2), 100, true).0, 80.0);
        assert_eq!(meter.read(t + Duration::from_secs(4), 100, true).0, 0.0);
    }

    #[test]
    fn focus_comparison_excludes_crossovers_and_resets_with_the_meter() {
        let t = Instant::now();
        let mut meter = Speed::new(true, t, 0, true);
        let mut keys = 0;
        for s in 1..=11 {
            let at = t + Duration::from_secs(s);
            let focused = s <= 5;
            keys += if focused { 100 } else if s == 6 { 60 } else { 90 };
            meter.record(at, keys, focused);
            let (_, _, split) = meter.read(at, keys, focused);
            assert_eq!(split[0], if s < 5 { 0.0 } else { 100.0 });
            assert_eq!(split[1], if s < 11 { 0.0 } else { 90.0 });
        }
        let mut cpu = Speed::new(false, t, keys, false);
        assert_eq!(cpu.read(t + Duration::from_secs(1), keys + 2, false), (2.0, false, [0.0; 2]));
        assert_eq!(cpu.read(t + Duration::from_secs(3), keys + 2, false).0, 0.0);
    }

    #[test]
    fn delayed_reporter_and_focus_switches_do_not_change_the_gpu_rate() {
        let t = Instant::now();
        let mut meter = Speed::new(true, t, 500, true);
        // Several batches can finish while the reporter is busy with a save.
        for i in 1..=500 {
            meter.record(t + Duration::from_millis(i * 100), 500 + 20 * i, i % 30 < 15);
        }
        let (rate, gpu, split) = meter.read(t + Duration::from_millis(50_030), 10_500, true);
        assert!(gpu);
        assert_eq!(rate, 200.0);
        assert_eq!(split, [200.0, 200.0]);
        let mut next = Speed::new(true, t, 10_500, false);
        assert_eq!(next.read(t, 10_500, false), (0.0, true, [0.0; 2]));
    }
}
