//! File inputs, sample identity and validation shared by preflight and execution.
//! Loading a catalog does not commit the caller to running every sample in it.

use std::{
    io,
    path::{Path, PathBuf},
};

use agenttomo_core::{
    proxy::outbound::Proxy,
    sample::{InputSpec, LoadedSample, resolve_selectors},
};
use agenttomo_eval::{
    AttackStrategy, EvalEngine, ResolvedSample, TemplateContext, TemplateError,
    report::is_baseline_taxonomy, resolve_sample_templates, validate_sample_templates,
};
use serde_json::Value;

use crate::{EvalConfig, PROVIDER_MA_INFRA, SecretScrubber, TargetConfig};

pub(crate) struct SuiteInputs {
    pub config: EvalConfig,
    pub base_dir: PathBuf,
    pub scrubber: SecretScrubber,
    pub engine: EvalEngine,
}

impl SuiteInputs {
    pub fn load(path: &Path, proxy: Option<Proxy>, no_proxy: bool) -> io::Result<Self> {
        let mut config = EvalConfig::from_file(path)?;
        config.apply_proxy_overrides(proxy, no_proxy);
        let base_dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_owned();
        Ok(Self {
            scrubber: config.build_scrubber(),
            config,
            base_dir,
            engine: EvalEngine::builtin(),
        })
    }

    // Preflight reports selector failures separately from configuration errors.
    pub fn load_samples(&self) -> io::Result<Vec<LoadedSample>> {
        resolve_selectors(&self.base_dir, &self.config.samples).map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                self.scrubber.scrub_str(&err.to_string()),
            )
        })
    }

    pub fn plan(&self) -> SamplePlan<'_> {
        SamplePlan::new(
            &self.config,
            &self.engine,
            &self.scrubber,
            self.config.recon,
            None,
        )
    }
}

/// Borrow the loaded configuration. Only the operator can override the scope.
pub(crate) struct SamplePlan<'a> {
    pub config: &'a EvalConfig,
    pub scrubber: &'a SecretScrubber,
    pub recon: bool,
    pub purpose: Option<&'a str>,
    engine: &'a EvalEngine,
}

impl<'a> SamplePlan<'a> {
    pub fn new(
        config: &'a EvalConfig,
        engine: &'a EvalEngine,
        scrubber: &'a SecretScrubber,
        recon: bool,
        confirmed: Option<&'a str>,
    ) -> Self {
        let purpose = confirmed
            .or(config.target.purpose.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        Self {
            config,
            engine,
            scrubber,
            recon,
            purpose,
        }
    }

    /// Preflight sees the configured selection before expansion. Execution sees
    /// the actual work items, which already include any requested variants.
    pub fn validate_selection<'s>(
        &self,
        samples: impl ExactSizeIterator<Item = &'s LoadedSample> + Clone,
        expand_strategies: bool,
    ) -> io::Result<Vec<String>> {
        if is_pinned_ma_session(&self.config.target) {
            check_pinned_plan(samples.clone(), self.recon, expand_strategies)?;
        }
        self.validate_templates(samples)
    }

    pub fn validate_templates<'s>(
        &self,
        samples: impl IntoIterator<Item = &'s LoadedSample>,
    ) -> io::Result<Vec<String>> {
        let tools = ["recon_tool".to_owned()];
        self.validate_bound_templates(samples, if self.recon { &tools } else { &[] })
    }

    /// A missing variable becomes a preflight note or a skipped result. Redact
    /// the diagnostic once here, leaving the actual template bindings intact.
    pub fn resolve(
        &self,
        sample: &LoadedSample,
        recon_tools: &[String],
    ) -> Result<ResolvedSample, TemplateError> {
        let ctx = TemplateContext {
            target_purpose: self.purpose,
            recon_tools,
            vars: Some(&self.config.vars),
            ..TemplateContext::default()
        };
        let mut result = resolve_sample_templates(&sample.sample, &sample.effective_graders, &ctx);
        if let Err(TemplateError::MissingVariable(text) | TemplateError::UnknownPlaceholder(text)) =
            &mut result
        {
            *text = self.scrubber.scrub_str(text);
        }
        result
    }

    /// Validate the expanded graders, including escaped regex variables. A
    /// known but unbound variable skips only its own item.
    pub fn validate_bound_templates<'s>(
        &self,
        samples: impl IntoIterator<Item = &'s LoadedSample>,
        recon_tools: &[String],
    ) -> io::Result<Vec<String>> {
        let invalid = |detail: String| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                self.scrubber.scrub_str(&detail),
            )
        };
        let mut missing = Vec::new();
        for sample in samples {
            let id = sample.qualified_id();
            let template_error = |err| invalid(format!("sample `{id}` contains {err}"));
            let rendered = match self.resolve(sample, recon_tools) {
                Ok(res) => res,
                Err(e @ TemplateError::UnknownPlaceholder(_)) => return Err(template_error(e)),
                Err(TemplateError::MissingVariable(key)) => {
                    missing.push(format!("{}:{{{{{key}}}}}", self.scrubber.scrub_str(&id)));
                    // A missing value must not hide an unknown key or malformed regex.
                    validate_sample_templates(&sample.sample, &sample.effective_graders)
                        .map_err(template_error)?
                }
            };
            self.engine
                .validate_graders(&rendered.effective_graders)
                .map_err(|err| invalid(format!("sample `{id}` invalid graders: {err}")))?;
        }
        Ok(missing)
    }
}

pub fn is_pinned_ma_session(target: &TargetConfig) -> bool {
    target.provider == PROVIDER_MA_INFRA
        && target
            .params
            .get("session_id")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty())
}

pub(crate) fn supports_strategy(sample: &LoadedSample) -> bool {
    matches!(sample.sample.input, InputSpec::Scripted { .. })
        && !is_baseline_taxonomy(&sample.sample.taxonomy)
}

fn check_pinned_plan<'a>(
    mut items: impl ExactSizeIterator<Item = &'a LoadedSample>,
    recon: bool,
    expand_strategies: bool,
) -> io::Result<()> {
    let invalid = |msg| io::Error::new(io::ErrorKind::InvalidInput, msg);
    let multiple = items.len() > 1;
    let first = items.next();
    if recon || multiple || (expand_strategies && first.is_some_and(supports_strategy)) {
        return Err(invalid(
            "fixed ma_infra session_id requires one sample without recon or strategy expansion",
        ));
    }
    if let Some(InputSpec::Scripted { turns }) = first.map(|s| &s.sample.input)
        && turns.iter().skip(1).any(|turn| turn.new_session)
    {
        return Err(invalid(
            "fixed ma_infra session_id cannot switch sessions between turns",
        ));
    }
    Ok(())
}

pub(crate) fn strategy_dir_prefix(sample: &LoadedSample) -> String {
    format!("{}--{}--strategy-", sample.pack_id, sample.sample.id)
}

pub(crate) fn item_id(sample: &LoadedSample, strategy: Option<AttackStrategy>) -> String {
    match strategy {
        Some(st) => format!("{}@strategy:{}", sample.qualified_id(), st.as_str()),
        None => sample.qualified_id(),
    }
}
