use argus_redact_core::detect_languages as core_detect;
use pyo3::prelude::*;

#[pyfunction]
pub fn detect_languages(text: &str) -> Vec<String> {
    core_detect(text)
}
