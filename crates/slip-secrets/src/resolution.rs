use std::collections::{BTreeMap, HashMap};

use slip_config::secret_spec::SecretCheck;

use crate::secrets::SecretsStore;
pub use slip_config::Revision;
use slip_config::{EnvironmentBinding, SecretSpec};

// Values must not be serializable or part of any deploy record.
pub struct Snapshot {
    pub revision: Revision,
    values: BTreeMap<String, String>,
    required: Vec<String>,
    optional: Vec<String>,
}

pub async fn read(
    binding: &EnvironmentBinding,
) -> Result<(BTreeMap<String, String>, Option<u64>), String> {
    crate::onepassword::snapshot(binding).await
}

pub async fn load(
    app: &str,
    store: Option<&SecretsStore>,
    spec: Option<&SecretSpec>,
    binding: Option<&EnvironmentBinding>,
    stage: &str,
    reader: impl AsyncFnOnce(
        &EnvironmentBinding,
    ) -> Result<(BTreeMap<String, String>, Option<u64>), String>,
) -> Result<Snapshot, String> {
    if let Some(spec) = spec {
        spec.authorize(stage, binding)?;
    }
    let (values, version) = if let Some(binding) = binding {
        reader(binding).await?
    } else {
        let values = store
            .map(|s| s.get_all(app))
            .transpose()
            .map_err(|_| "cannot read app secrets; check storage, permissions and UTF-8 encoding")?
            .unwrap_or_default();
        (values.into_iter().collect(), None)
    };
    let (required, optional) = match spec {
        Some(spec) => (spec.required.clone(), spec.optional.clone()),
        None => (binding.map(|b| b.keys.clone()).unwrap_or_default(), vec![]),
    };
    Ok(Snapshot {
        revision: Revision {
            environment: binding.map(|b| b.environment.clone()),
            declaration: spec.cloned(),
            version,
        },
        values,
        required,
        optional,
    })
}

impl Snapshot {
    fn missing(&self, keys: &[String]) -> Vec<String> {
        keys.iter()
            .filter(|key| {
                let source = self
                    .revision
                    .declaration
                    .as_ref()
                    .map_or(key.as_str(), |s| s.source(key));
                self.values.get(source).is_none_or(String::is_empty)
            })
            .cloned()
            .collect()
    }

    pub fn check(&self, deployed: Option<&Revision>) -> SecretCheck {
        let deployed_version = deployed.and_then(|r| r.version);
        let available_version = self.revision.version;
        let drift = match deployed {
            Some(r) if r.environment != self.revision.environment => "outdated",
            _ if self.revision.environment.is_none() => "untracked",
            _ => match (deployed_version, available_version) {
                (Some(a), Some(b)) if a == b => "current",
                (Some(_), Some(_)) => "outdated",
                _ => "unknown",
            },
        };
        SecretCheck {
            provider: if self.revision.environment.is_some() {
                "1password"
            } else {
                "local"
            }
            .into(),
            required: self.required.clone(),
            optional: self.optional.clone(),
            missing_required: self.missing(&self.required),
            missing_optional: self.missing(&self.optional),
            deployed_version,
            available_version,
            drift: drift.into(),
        }
    }

    pub fn reselect(
        &mut self,
        spec: Option<&SecretSpec>,
        binding: Option<&EnvironmentBinding>,
    ) -> Result<(), String> {
        if self.revision.environment.as_deref() != binding.map(|b| b.environment.as_str()) {
            return Err("cannot reuse a snapshot from a different provider or Environment".into());
        }
        if let Some(spec) = spec {
            spec.authorize("production", binding)?;
        }
        self.revision.declaration = spec.cloned();
        self.required = spec
            .map(|s| s.required.clone())
            .or_else(|| binding.map(|b| b.keys.clone()))
            .unwrap_or_default();
        self.optional = spec.map(|s| s.optional.clone()).unwrap_or_default();
        Ok(())
    }

    pub fn resolve(&self) -> Result<(HashMap<String, String>, Revision), String> {
        let missing = self.missing(&self.required);
        if !missing.is_empty() {
            return Err(format!("set the required secrets: {}", missing.join(", ")));
        }
        let values = match &self.revision.declaration {
            Some(spec) => spec.select(&self.values)?,
            None if self.revision.environment.is_some() && self.values.is_empty() => {
                return Err("populate the selected 1Password Environment".into());
            }
            None => self.values.clone(),
        };
        Ok((values.into_iter().collect(), self.revision.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn compare_only_known_versions_of_the_same_environment() {
        let binding = EnvironmentBinding {
            credential: None,
            alias: Some("web-prod".into()),
            environment: "a".repeat(26),
            keys: vec!["SOURCE".into(), "OPTIONAL".into()],
        };
        let spec: SecretSpec = toml::from_str("provider='1password'\nenvironment='web-prod'\nrequired=['URL']\noptional=['OPTIONAL']\n[mapping]\nURL='SOURCE'").unwrap();
        let snapshot = load(
            "web",
            None,
            Some(&spec),
            Some(&binding),
            "production",
            async |_| {
                Ok((
                    BTreeMap::from([("SOURCE".into(), "private".into())]),
                    Some(7),
                ))
            },
        )
        .await
        .unwrap();
        let mut previous = snapshot.revision.clone();
        let report = snapshot.check(Some(&previous));
        assert_eq!(report.drift, "current");
        assert_eq!(report.missing_optional, ["OPTIONAL"]);
        assert!(!serde_json::to_string(&report).unwrap().contains("private"));
        previous.version = None;
        assert_eq!(snapshot.check(Some(&previous)).drift, "unknown");
        previous.version = Some(6);
        assert_eq!(snapshot.check(Some(&previous)).drift, "outdated");
        previous.version = Some(7);
        previous.environment = Some("b".repeat(26));
        assert_eq!(snapshot.check(Some(&previous)).drift, "outdated");
        assert_eq!(snapshot.resolve().unwrap().0["URL"], "private");
    }

    #[tokio::test]
    async fn production_declaration_cannot_fetch_preview_secrets() {
        let binding = EnvironmentBinding {
            credential: None,
            alias: Some("dev".into()),
            environment: "a".repeat(26),
            keys: vec![],
        };
        let spec: SecretSpec =
            toml::from_str("provider='1password'\nenvironment='dev'\nrequired=['URL']").unwrap();
        let result = load(
            "web",
            None,
            Some(&spec),
            Some(&binding),
            "preview",
            async |_| panic!("unauthorized read"),
        )
        .await;
        assert!(result.is_err());
    }
}
