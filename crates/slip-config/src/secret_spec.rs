use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::config::EnvironmentBinding;

#[derive(Serialize, Deserialize)]
pub struct SecretCheck {
    pub provider: String,
    pub required: Vec<String>,
    pub optional: Vec<String>,
    pub missing_required: Vec<String>,
    pub missing_optional: Vec<String>,
    pub deployed_version: Option<u64>,
    pub available_version: Option<u64>,
    pub drift: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Revision {
    pub environment: Option<String>,
    pub version: Option<u64>,
    pub declaration: Option<SecretSpec>,
}

// ─── Secret key validation ──────────────────────────────────────────────────────

/// Validate a secret key name.
///
/// Rules:
/// - Non-empty
/// - Alphanumeric and underscores only
/// - Must start with a letter or underscore
/// - Maximum 256 characters
pub fn validate_secret_key(key: &str) -> Result<(), String> {
    if key.is_empty() {
        return Err("secret key must not be empty".to_string());
    }
    if key.len() > 256 {
        return Err(format!(
            "secret key must be 256 characters or less (got {})",
            key.len()
        ));
    }
    if !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err(
            "secret key must contain only alphanumeric characters and underscores".to_string(),
        );
    }
    if !key.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') {
        return Err("secret key must start with a letter or underscore".to_string());
    }
    Ok(())
}

pub fn valid_key(key: &str) -> bool {
    validate_secret_key(key).is_ok()
        && !key.starts_with("__")
        && !matches!(key, "OP_SERVICE_ACCOUNT_TOKEN" | "SLIP_TOKEN")
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stage {
    environment: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretSpec {
    pub provider: String,
    #[serde(default)]
    pub required: Vec<String>,
    #[serde(default)]
    pub optional: Vec<String>,
    #[serde(default)]
    pub mapping: BTreeMap<String, String>,
    environment: Option<String>,
    development: Option<Stage>,
    production: Option<Stage>,
    preview: Option<Stage>,
}

impl SecretSpec {
    fn targets(&self) -> impl Iterator<Item = &String> {
        self.required.iter().chain(&self.optional)
    }

    pub fn validate(&self) -> Result<(), String> {
        let environments = [
            self.environment.as_deref(),
            self.environment("development"),
            self.environment("production"),
            self.environment("preview"),
        ];
        let has_environment = environments.iter().any(Option::is_some);
        match self.provider.as_str() {
            "local" if has_environment => {
                return Err("remove 1Password environments from local [secrets]".into());
            }
            "1password" if !has_environment => {
                return Err("declare a 1Password environment in [secrets] or a stage".into());
            }
            "local" | "1password" => {}
            _ => return Err("set secrets.provider to 'local' or '1password'".into()),
        }
        for name in environments.into_iter().flatten() {
            if name.is_empty() || name.trim() != name || name.chars().any(char::is_control) {
                return Err("use a nonempty Environment ID or name without surrounding whitespace or control characters".into());
            }
        }
        let mut declared = BTreeSet::new();
        for target in self.targets() {
            if !valid_key(target) || !declared.insert(target) {
                return Err("use unique, valid, non-reserved secret target names".into());
            }
        }
        for (target, source) in &self.mapping {
            if !declared.contains(target) {
                return Err("declare each secrets.mapping target as required or optional".into());
            }
            if !valid_key(source) {
                return Err("use valid, non-reserved source names in secrets.mapping".into());
            }
        }
        Ok(())
    }

    pub fn environment(&self, stage: &str) -> Option<&str> {
        let specific = match stage {
            "development" => &self.development,
            "production" => &self.production,
            "preview" => return self.preview.as_ref().map(|s| s.environment.as_str()),
            _ => return None,
        };
        specific
            .as_ref()
            .map(|s| s.environment.as_str())
            .or(self.environment.as_deref())
    }

    pub fn source<'a>(&'a self, target: &'a str) -> &'a str {
        self.mapping.get(target).map_or(target, String::as_str)
    }

    pub fn select(
        &self,
        values: &BTreeMap<String, String>,
    ) -> Result<BTreeMap<String, String>, String> {
        self.validate()?;
        let mut selected = BTreeMap::new();
        for target in &self.required {
            let value = values
                .get(self.source(target))
                .filter(|v| !v.is_empty())
                .ok_or_else(|| format!("set a nonempty value for required secret {target}"))?;
            selected.insert(target.clone(), value.clone());
        }
        for target in &self.optional {
            if let Some(value) = values.get(self.source(target)).filter(|v| !v.is_empty()) {
                selected.insert(target.clone(), value.clone());
            }
        }
        Ok(selected)
    }

    pub fn authorize(
        &self,
        stage: &str,
        binding: Option<&EnvironmentBinding>,
    ) -> Result<(), String> {
        self.validate()?;
        if !matches!(stage, "development" | "production" | "preview") {
            return Err("choose development, production or preview for secrets".into());
        }
        let binding = match (self.provider.as_str(), binding) {
            ("local", None) => return Ok(()),
            ("1password", Some(binding)) => binding,
            _ => return Err("match secrets.provider to the daemon's app binding".into()),
        };
        let environment = self
            .environment(stage)
            .ok_or_else(|| format!("set secrets.{stage}.environment for this deployment"))?;
        if environment != binding.environment && Some(environment) != binding.alias.as_deref() {
            return Err(format!(
                "match the {stage} Environment to the daemon's bound ID or alias"
            ));
        }
        if !binding.keys.is_empty() {
            for target in self.targets() {
                let source = self.source(target);
                if !binding.keys.iter().any(|key| key == source) {
                    return Err(format!("choose an authorized secret source for {target}"));
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::repo_config::parse_repo_config;

    fn parse(body: &str) -> Result<SecretSpec, toml::de::Error> {
        let config = format!("[app]\nname='testapp'\n[secrets]\n{body}");
        Ok(parse_repo_config(config.as_bytes())?.secrets.unwrap())
    }

    #[test]
    fn rejects_invalid_declarations_at_parse_time() {
        for body in [
            "provider='unknown'",
            "provider='local'\nenvironment='prod'",
            "provider='local'\nrequried=['A']",
            "provider='local'\nrequired=['A','A']",
            "provider='local'\nrequired=['A']\noptional=['A']",
            "provider='local'\noptional=['NOT-VALID']",
            "provider='local'\nrequired=['__deploy_key']",
            "provider='local'\noptional=['OP_SERVICE_ACCOUNT_TOKEN']",
            "provider='local'\nmapping={A='B'}",
            "provider='local'\nrequired=['A']\nmapping={A='SLIP_TOKEN'}",
            "provider='local'\nrequired=['A']\nmapping={A='__internal'}",
            "provider='1password'",
            "provider='1password'\nenvironment='   '",
            "provider='1password'\n[secrets.preview]\nenvironment='x'\nkeys=[]",
        ] {
            assert!(parse(body).is_err(), "{body}");
        }
    }

    #[test]
    fn selects_only_declared_targets_from_original_sources() {
        let spec =
            parse("provider='local'\nrequired=['A']\noptional=['B','C']\nmapping={A='B',B='D'}")
                .unwrap();
        let mut values = BTreeMap::from([
            ("A".into(), "wrong".into()),
            ("D".into(), "second".into()),
            ("EXTRA".into(), "private".into()),
        ]);
        assert!(spec.select(&values).is_err());
        values.insert("B".into(), String::new());
        assert!(spec.select(&values).is_err());
        values.insert("B".into(), "first".into());
        values.insert("C".into(), String::new());
        assert_eq!(
            spec.select(&values).unwrap(),
            BTreeMap::from([("A".into(), "first".into()), ("B".into(), "second".into()),])
        );
    }

    #[test]
    fn authorizes_only_bound_environments_and_sources() {
        let spec = parse("provider='1password'\nenvironment='Production Main'\nrequired=['A']\noptional=['B']\nmapping={B='C'}\n[secrets.development]\nenvironment='dev'").unwrap();
        let mut binding = EnvironmentBinding {
            credential: None,
            environment: "abcdefghijklmnopqrstuvwxyz".into(),
            alias: None,
            keys: vec![],
        };
        assert!(spec.authorize("production", None).is_err());
        assert!(spec.authorize("production", Some(&binding)).is_err());
        binding.alias = Some("Production Main".into());
        assert!(spec.authorize("production", Some(&binding)).is_ok());
        assert!(spec.authorize("development", Some(&binding)).is_err());
        assert_eq!(spec.environment("preview"), None);
        assert!(spec.authorize("preview", Some(&binding)).is_err());
        assert!(spec.authorize("other", Some(&binding)).is_err());
        binding.keys = vec!["A".into(), "B".into()];
        assert!(spec.authorize("production", Some(&binding)).is_err());
        binding.keys.push("C".into());
        assert!(spec.authorize("production", Some(&binding)).is_ok());
        let preview = parse(
            "provider='1password'\n[secrets.preview]\nenvironment='abcdefghijklmnopqrstuvwxyz'",
        )
        .unwrap();
        assert!(preview.authorize("preview", Some(&binding)).is_ok());
        let local = parse("provider='local'").unwrap();
        assert!(local.authorize("production", Some(&binding)).is_err());
        assert!(local.authorize("production", None).is_ok());
    }
}
