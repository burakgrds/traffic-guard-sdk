use std::sync::{Arc, PoisonError, RwLock};

use guard_core::GuardEngine;

/// An engine that can be replaced while traffic is being served.
///
/// Clones refer to the same engine: keep one, give another to
/// [`GuardLayer`](crate::GuardLayer). Inspections take only a brief lock to look
/// up the engine, so replacing it does not wait for them. An inspection that is
/// already running finishes with the engine it started with.
///
/// The inspection of a message starts with its headers and lasts until its body
/// ends, so a long response keeps using the engine that was in place when it
/// started.
///
/// ```
/// use guard_core::{GuardEngine, GuardError, SecretLeaks};
/// use guard_http::{GuardEvent, GuardLayer, SharedEngine};
///
/// # fn main() -> Result<(), GuardError> {
/// let engine = SharedEngine::new(GuardEngine::builder().with_default_rules().build()?);
/// let layer = GuardLayer::new(engine.clone(), |event: GuardEvent| println!("{event:?}"));
///
/// // Later, for example when the configuration changes:
/// engine.replace(GuardEngine::builder().rule(SecretLeaks::new()?).build()?);
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct SharedEngine(Arc<RwLock<Arc<GuardEngine>>>);

impl SharedEngine {
    /// Makes `engine` replaceable.
    #[must_use]
    pub fn new(engine: impl Into<Arc<GuardEngine>>) -> Self {
        Self(Arc::new(RwLock::new(engine.into())))
    }

    /// Returns the engine in use now.
    #[must_use]
    pub fn current(&self) -> Arc<GuardEngine> {
        // Poisoning is harmless: the lock guards a single pointer, which is
        // never left half-written.
        Arc::clone(&self.0.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Uses `engine` for every inspection that starts from now on.
    pub fn replace(&self, engine: impl Into<Arc<GuardEngine>>) {
        let mut next = engine.into();
        std::mem::swap(
            &mut *self.0.write().unwrap_or_else(PoisonError::into_inner),
            &mut next,
        );
        // `next` is now the old engine. It is dropped here, after the lock has
        // been released.
    }
}

impl From<GuardEngine> for SharedEngine {
    fn from(engine: GuardEngine) -> Self {
        Self::new(engine)
    }
}

impl From<Arc<GuardEngine>> for SharedEngine {
    fn from(engine: Arc<GuardEngine>) -> Self {
        Self::new(engine)
    }
}
