//! Build the portable bundle from resolved components. Files sitting beside
//! those components have no place in a validation or execution request.

use super::{
    BTreeMap, BTreeSet, CompiledOpenFactory, DomainError, DomainResult, HookSource,
    LoadedImportSource, OpenFactoryBundle, compile_factory, compile_open_factory,
};

impl HookSource {
    /// Resolve a repository policy file or directory sidecar. Absolute runner
    /// paths are never interpreted relative to the bundle or read from the host.
    pub fn policy_file<'a>(
        &self,
        files: &'a BTreeMap<String, String>,
    ) -> Option<(&'a String, &'a String)> {
        self.repository.as_ref()?;
        files.get_key_value(&self.path).or_else(|| {
            files.get_key_value(&format!("{}/hooks.json", self.path.trim_end_matches('/')))
        })
    }
}

impl LoadedImportSource {
    pub(super) fn record_input(&self, path: &str) {
        if let Some(paths) = &self.consumed {
            paths.borrow_mut().insert(path.to_owned());
        }
    }

    pub(super) fn input(&self, path: &str) -> Option<&String> {
        let content = self.files.get(path)?;
        self.record_input(path);
        Some(content)
    }
}

#[derive(Default)]
pub(super) struct ExecutionInputs {
    root: BTreeSet<String>,
    imports: BTreeMap<String, BTreeSet<String>>,
}

impl ExecutionInputs {
    pub(super) fn collect(
        &mut self,
        compiled: &CompiledOpenFactory,
        prompt_files: BTreeSet<String>,
        sources: BTreeMap<String, LoadedImportSource>,
    ) {
        self.root = prompt_files;
        self.root.insert("factory.yaml".to_owned());
        self.root.extend(compiled.hook_files.keys().cloned());
        for alias in compiled.imports.keys() {
            self.root.insert(format!("imports/{alias}.yaml"));
            self.root.insert(format!("imports/{alias}.yml"));
        }
        for name in compiled.workers.keys() {
            self.root.insert(format!("workers/{name}/worker.md"));
        }
        for name in compiled.runners.keys() {
            self.root.insert(format!("runners/{name}.yaml"));
        }
        for name in compiled.routers.keys() {
            self.root.insert(format!("routers/{name}.yaml"));
        }
        for name in compiled.webhooks.keys() {
            self.root.insert(format!("webhooks/{name}.yaml"));
        }
        for name in compiled.automations.keys() {
            self.root
                .insert(format!("automations/{name}/automation.md"));
        }
        for name in compiled.scorers.keys() {
            self.root.insert(format!("scorers/{name}/scorer.md"));
        }
        for (suite, benchmark) in &compiled.benchmarks {
            self.root.insert(format!("benchmarks/{suite}/suite.yaml"));
            for task in &benchmark.task_order {
                self.root
                    .insert(format!("benchmarks/{suite}/tasks/{task}.yaml"));
            }
        }

        let worker_skills = compiled
            .workers
            .values()
            .flat_map(|w| w.effective_skills.values());
        for skill in compiled.skills.values().chain(worker_skills) {
            if let Some((alias, path)) = skill
                .source_path
                .strip_prefix('@')
                .and_then(|p| p.split_once('/'))
            {
                if let Some(source) = sources.get(alias) {
                    source.record_input(path);
                }
            } else {
                self.root.insert(skill.source_path.clone());
            }
        }
        for (alias, source) in sources {
            if !source.manifest.bundles.is_empty() {
                source.record_input("warp-factory-component-exports.yaml");
            }
            if let Some(consumed) = source.consumed {
                let paths = consumed.into_inner();
                let paths = match source.manifest.path {
                    Some(prefix) => paths.into_iter().map(|p| format!("{prefix}/{p}")).collect(),
                    None => paths,
                };
                self.imports.insert(alias, paths);
            }
        }
    }
}

impl OpenFactoryBundle {
    /// Validate locally and return only the files needed to reproduce this
    /// compilation remotely. A changed projection must compile identically.
    pub fn compile_for_execution(mut self) -> DomainResult<(Self, CompiledOpenFactory)> {
        let mut inputs = ExecutionInputs::default();
        let compiled = compile_factory(&self, Some(&mut inputs))?;
        let root_len = self.files.len();
        let import_len = self.imported_sources.len();
        self.files.retain(|path, _| inputs.root.contains(path));
        let mut reduced = self.files.len() != root_len;
        self.imported_sources.retain(|alias, bundle| {
            let Some(paths) = inputs.imports.get(alias) else {
                return false;
            };
            let old_len = bundle.files.len();
            bundle.files.retain(|path, _| paths.contains(path));
            reduced |= bundle.files.len() != old_len || !bundle.imported_sources.is_empty();
            bundle.imported_sources.clear();
            true
        });
        if (reduced || import_len != self.imported_sources.len())
            && compile_open_factory(&self)? != compiled
        {
            return Err(DomainError::validation(
                "portable factory bundle does not reproduce the local compilation",
            ));
        }
        Ok((self, compiled))
    }
}
