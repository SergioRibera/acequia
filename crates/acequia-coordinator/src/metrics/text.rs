//! The text exposition formats: OpenMetrics 1.0 and the Prometheus text
//! format 0.0.4 it grew out of. They differ only in how counters are named
//! in their metadata and in OpenMetrics' closing `# EOF`.

use std::fmt::Write as _;

use super::registry::HistogramData;

/// Which text format a scrape gets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    /// `application/openmetrics-text; version=1.0.0`.
    OpenMetrics,
    /// `text/plain; version=0.0.4`.
    Prometheus,
}

impl Format {
    /// The format an `Accept` header asks for: OpenMetrics when it names
    /// it, the Prometheus text format otherwise.
    #[must_use]
    pub fn negotiate(accept: Option<&str>) -> Self {
        match accept {
            Some(accept) if accept.contains("application/openmetrics-text") => Self::OpenMetrics,
            _ => Self::Prometheus,
        }
    }

    /// The `Content-Type` of a body in this format.
    #[must_use]
    pub const fn content_type(self) -> &'static str {
        match self {
            Self::OpenMetrics => "application/openmetrics-text; version=1.0.0; charset=utf-8",
            Self::Prometheus => "text/plain; version=0.0.4; charset=utf-8",
        }
    }
}

/// Writes metric families into one exposition.
#[derive(Debug)]
pub struct Exposition {
    out: String,
    format: Format,
}

impl Exposition {
    /// An empty exposition in `format`.
    #[must_use]
    pub fn new(format: Format) -> Self {
        Self {
            out: String::with_capacity(16 * 1024),
            format,
        }
    }

    /// A counter family `name` (without `_total`).
    pub fn counter<const N: usize>(
        &mut self,
        name: &str,
        help: &str,
        keys: [&str; N],
        samples: impl IntoIterator<Item = ([&'static str; N], u64)>,
    ) {
        match self.format {
            Format::OpenMetrics => self.header(name, "counter", help),
            Format::Prometheus => self.header(&format!("{name}_total"), "counter", help),
        }
        for (labels, value) in samples {
            self.sample(&format!("{name}_total"), &keys, &labels, None, value);
        }
    }

    /// A gauge family.
    pub fn gauge<const N: usize>(
        &mut self,
        name: &str,
        help: &str,
        keys: [&str; N],
        samples: impl IntoIterator<Item = ([&'static str; N], i64)>,
    ) {
        self.header(name, "gauge", help);
        for (labels, value) in samples {
            self.sample(name, &keys, &labels, None, value);
        }
    }

    /// A gauge family of floating point values.
    pub fn gauge_f64(&mut self, name: &str, help: &str, value: f64) {
        self.header(name, "gauge", help);
        let _ = writeln!(self.out, "{name} {}", float(value));
    }

    /// A histogram family with bucket `bounds`.
    pub fn histogram<const N: usize>(
        &mut self,
        name: &str,
        help: &str,
        keys: [&str; N],
        bounds: &[f64],
        samples: impl IntoIterator<Item = ([&'static str; N], HistogramData)>,
    ) {
        self.header(name, "histogram", help);
        let bucket = format!("{name}_bucket");
        for (labels, data) in samples {
            let mut cumulative = 0;
            for (slot, count) in data.buckets.iter().enumerate() {
                cumulative += count;
                let le = bounds
                    .get(slot)
                    .map_or_else(|| "+Inf".to_owned(), |b| float(*b));
                self.sample(&bucket, &keys, &labels, Some(&le), cumulative);
            }
            self.sample(&format!("{name}_count"), &keys, &labels, None, data.count);
            self.out.push_str(name);
            self.out.push_str("_sum");
            self.labels(&keys, &labels, None);
            let _ = writeln!(self.out, " {}", float(data.sum));
        }
    }

    /// The finished body.
    #[must_use]
    pub fn finish(mut self) -> String {
        if self.format == Format::OpenMetrics {
            self.out.push_str("# EOF\n");
        }
        self.out
    }

    fn header(&mut self, name: &str, kind: &str, help: &str) {
        let _ = writeln!(self.out, "# HELP {name} {}", escape_help(help));
        let _ = writeln!(self.out, "# TYPE {name} {kind}");
    }

    fn sample<const N: usize>(
        &mut self,
        name: &str,
        keys: &[&str; N],
        labels: &[&'static str; N],
        le: Option<&str>,
        value: impl std::fmt::Display,
    ) {
        self.out.push_str(name);
        self.labels(keys, labels, le);
        let _ = writeln!(self.out, " {value}");
    }

    fn labels<const N: usize>(
        &mut self,
        keys: &[&str; N],
        labels: &[&'static str; N],
        le: Option<&str>,
    ) {
        if N == 0 && le.is_none() {
            return;
        }
        self.out.push('{');
        let mut first = true;
        for (key, value) in keys.iter().zip(labels) {
            if !first {
                self.out.push(',');
            }
            first = false;
            let _ = write!(self.out, "{key}=\"{}\"", escape_value(value));
        }
        if let Some(le) = le {
            if !first {
                self.out.push(',');
            }
            let _ = write!(self.out, "le=\"{le}\"");
        }
        self.out.push('}');
    }
}

/// A float as both formats spell it (`1.0`, `0.005`, `+Inf`).
fn float(value: f64) -> String {
    if value.is_infinite() {
        if value > 0.0 { "+Inf" } else { "-Inf" }.to_owned()
    } else if value.is_nan() {
        "NaN".to_owned()
    } else {
        format!("{value:?}")
    }
}

fn escape_value(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

fn escape_help(help: &str) -> String {
    help.replace('\\', "\\\\").replace('\n', "\\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn openmetrics_names_counter_families_without_their_suffix() {
        let mut exposition = Exposition::new(Format::OpenMetrics);
        exposition.counter("acequia_x", "Things.", ["kind"], [(["a"], 2)]);
        exposition.gauge("acequia_y", "Level.", [], [([], -3)]);
        assert_eq!(
            exposition.finish(),
            "# HELP acequia_x Things.\n# TYPE acequia_x counter\nacequia_x_total{kind=\"a\"} 2\n\
             # HELP acequia_y Level.\n# TYPE acequia_y gauge\nacequia_y -3\n# EOF\n"
        );
    }

    #[test]
    fn prometheus_names_counter_families_with_their_suffix() {
        let mut exposition = Exposition::new(Format::Prometheus);
        exposition.counter("acequia_x", "Things.", [], [([], 1)]);
        assert_eq!(
            exposition.finish(),
            "# HELP acequia_x_total Things.\n# TYPE acequia_x_total counter\nacequia_x_total 1\n"
        );
    }

    #[test]
    fn histograms_are_cumulative_and_end_in_inf() {
        let mut exposition = Exposition::new(Format::OpenMetrics);
        let data = HistogramData {
            buckets: vec![1, 2, 3],
            count: 6,
            sum: 7.5,
        };
        exposition.histogram("acequia_h", "Time.", ["op"], &[0.5, 1.0], [(["x"], data)]);
        let body = exposition.finish();
        assert!(body.contains("acequia_h_bucket{op=\"x\",le=\"0.5\"} 1\n"));
        assert!(body.contains("acequia_h_bucket{op=\"x\",le=\"1.0\"} 3\n"));
        assert!(body.contains("acequia_h_bucket{op=\"x\",le=\"+Inf\"} 6\n"));
        assert!(body.contains("acequia_h_count{op=\"x\"} 6\n"));
        assert!(body.contains("acequia_h_sum{op=\"x\"} 7.5\n"));
    }

    #[test]
    fn label_values_are_escaped() {
        let mut exposition = Exposition::new(Format::Prometheus);
        exposition.gauge("g", "h", ["k"], [(["a\"b\\c\nd"], 1)]);
        assert!(exposition.finish().contains("g{k=\"a\\\"b\\\\c\\nd\"} 1"));
    }

    #[test]
    fn negotiation_prefers_what_the_scraper_names() {
        assert_eq!(
            Format::negotiate(Some(
                "application/openmetrics-text;version=1.0.0,text/plain;q=0.5"
            )),
            Format::OpenMetrics
        );
        assert_eq!(Format::negotiate(Some("text/plain")), Format::Prometheus);
        assert_eq!(Format::negotiate(None), Format::Prometheus);
    }
}
