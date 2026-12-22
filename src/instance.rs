//! The connection name of a Cloud SQL instance.

use std::{error::Error, fmt, str::FromStr};

/// The connection name of a Cloud SQL instance: `project:region:instance`.
///
/// The project of an old Google Workspace domain has a colon of its own, as in
/// `example.com:project:region:instance`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct InstanceName {
    project: String,
    region: String,
    instance: String,
}

impl InstanceName {
    /// The project ID, with the domain if the project has one.
    #[must_use]
    pub fn project(&self) -> &str {
        &self.project
    }

    /// The region, for example `europe-west1`.
    #[must_use]
    pub fn region(&self) -> &str {
        &self.region
    }

    /// The name of the instance inside the project.
    #[must_use]
    pub fn instance(&self) -> &str {
        &self.instance
    }
}

impl fmt::Display for InstanceName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}:{}", self.project, self.region, self.instance)
    }
}

impl FromStr for InstanceName {
    type Err = InstanceNameError;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        let parts: Vec<&str> = name.split(':').collect();
        let (domain, project, region, instance) = match parts[..] {
            [project, region, instance] => (None, project, region, instance),
            [domain, project, region, instance] => (Some(domain), project, region, instance),
            _ => return Err(InstanceNameError(name.to_owned())),
        };
        if !parts.iter().copied().all(is_valid) {
            return Err(InstanceNameError(name.to_owned()));
        }
        Ok(Self {
            project: domain.map_or_else(
                || project.to_owned(),
                |domain| format!("{domain}:{project}"),
            ),
            region: region.to_owned(),
            instance: instance.to_owned(),
        })
    }
}

/// The parts go into the path of a URL, so a part has only characters that are safe there, and
/// `..` is not a part.
fn is_valid(part: &str) -> bool {
    part.starts_with(|c: char| c.is_ascii_alphanumeric())
        && part
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_'))
}

/// The text is not a connection name of an instance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstanceNameError(String);

impl fmt::Display for InstanceNameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "`{}` is not a connection name of a Cloud SQL instance, which looks like `project:region:instance`",
            self.0
        )
    }
}

impl Error for InstanceNameError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_name() {
        let name: InstanceName = "project:region:instance".parse().unwrap();
        assert_eq!(name.project(), "project");
        assert_eq!(name.region(), "region");
        assert_eq!(name.instance(), "instance");
        assert_eq!(name.to_string(), "project:region:instance");
    }

    #[test]
    fn keeps_the_domain_in_the_project() {
        let name: InstanceName = "example.com:project:region:instance".parse().unwrap();
        assert_eq!(name.project(), "example.com:project");
        assert_eq!(name.region(), "region");
        assert_eq!(name.instance(), "instance");
        assert_eq!(name.to_string(), "example.com:project:region:instance");
    }

    #[test]
    fn rejects_other_texts() {
        for text in [
            "",
            "instance",
            "region:instance",
            "project:region:",
            ":region:instance",
            "project::instance",
            "a:b:c:d:e",
            "project:region:instance ",
            "project:region:in/stance",
            "..:region:instance",
        ] {
            let error = text.parse::<InstanceName>().unwrap_err();
            assert!(error.to_string().contains(&format!("`{text}`")));
        }
    }
}
