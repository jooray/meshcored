//! Flood-scope catalogue (`mesh_regions.json` from meshcore-open) and `regions.resolve`.

use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Debug, Clone, Deserialize, PartialEq)]
pub struct Region {
    pub name: String,
    pub label: String,
    #[serde(default = "city")]
    pub kind: String,
    pub lat: f64,
    pub lon: f64,
    #[serde(rename = "radiusKm")]
    pub radius_km: f64,
}

fn city() -> String {
    "city".into()
}

impl Region {
    pub fn to_json(&self) -> Value {
        json!({"name":self.name,"label":self.label,"kind":self.kind,"lat":self.lat,"lon":self.lon,"radiusKm":self.radius_km})
    }
}

#[derive(Debug, Clone, Default)]
pub struct RegionCatalog {
    pub regions: Vec<Region>,
}

#[derive(Deserialize)]
struct File {
    regions: Vec<Region>,
}

impl RegionCatalog {
    /// The catalogue shipped with meshcore-open, compiled in.
    pub fn builtin() -> Self {
        Self::from_json(include_str!("mesh_regions.json")).expect("bundled catalogue parses")
    }

    pub fn from_json(s: &str) -> Result<Self, serde_json::Error> {
        Ok(RegionCatalog { regions: serde_json::from_str::<File>(s)?.regions })
    }

    pub fn contains(&self, name: &str) -> bool {
        self.regions.iter().any(|r| r.name == name)
    }

    /// Nearest centre whose circle contains the point, with the distance in km.
    pub fn resolve(&self, lat: f64, lon: f64) -> Option<(&Region, f64)> {
        self.regions
            .iter()
            .map(|r| (r, distance_km(lat, lon, r.lat, r.lon)))
            .filter(|(r, d)| *d <= r.radius_km)
            .min_by(|a, b| a.1.total_cmp(&b.1))
    }
}

pub fn distance_km(lat1: f64, lon1: f64, lat2: f64, lon2: f64) -> f64 {
    let (p1, p2) = (lat1.to_radians(), lat2.to_radians());
    let dphi = p2 - p1;
    let dl = (lon2 - lon1).to_radians();
    let a = (dphi / 2.0).sin().powi(2) + p1.cos() * p2.cos() * (dl / 2.0).sin().powi(2);
    2.0 * 6371.0 * a.sqrt().asin()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bratislava_beats_slovakia() {
        let c = RegionCatalog::builtin();
        assert!(c.contains("sk"));
        let (r, d) = c.resolve(48.15, 17.11).unwrap();
        assert_eq!(r.name, "sk-ba");
        assert!(d < 5.0);
        assert!(c.resolve(0.0, 0.0).is_none());
    }
}
