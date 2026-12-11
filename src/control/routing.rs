use std::sync::{Mutex, Weak};

use http::{HeaderMap, HeaderValue};
use serde::{Deserialize, Deserializer};

use crate::protocol::Json;

pub(super) fn hint(headers: &HeaderMap) -> Option<HeaderValue> {
    let mut values = headers.get_all("x-tunnel-shard-token").iter();
    let mut token = values.next()?.clone();
    let bytes = token.as_bytes();
    if values.next().is_some()
        || !(1..=4096).contains(&bytes.len())
        || !bytes
            .iter()
            .all(|byte| (0x21..=0x7e).contains(byte) && *byte != b',')
    {
        return None;
    }
    token.set_sensitive(true);
    Some(token)
}

#[derive(Clone)]
pub(super) struct Correction {
    revision: u64,
    token: HeaderValue,
}

impl Correction {
    pub fn parse(headers: &HeaderMap, body: &[u8]) -> Result<Option<Self>, ()> {
        #[derive(Deserialize)]
        struct Envelope {
            #[serde(default, deserialize_with = "present")]
            error: Option<Json>,
        }
        #[derive(Deserialize)]
        struct Metadata {
            #[serde(default, deserialize_with = "present")]
            code: Option<Json>,
            #[serde(default, deserialize_with = "present")]
            policy_revision: Option<Json>,
            #[serde(default, deserialize_with = "present")]
            shard_token: Option<Json>,
        }
        fn present<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<Json>, D::Error> {
            Json::deserialize(deserializer).map(Some)
        }

        let envelope: Envelope = serde_json::from_slice(body).map_err(|_| ())?;
        let Some(error) = envelope.error else {
            return Ok(None);
        };
        let metadata: Metadata = serde_json::from_str(error.get()).map_err(|_| ())?;
        let code = metadata
            .code
            .as_deref()
            .and_then(|code| serde_json::from_str::<String>(code.get()).ok());
        if code.as_deref() != Some("wrong_cluster") {
            return Ok(None);
        }
        let token = hint(headers).ok_or(())?;
        let bytes = token.as_bytes();
        if let Some(copy) = metadata.shard_token {
            let copy: String = serde_json::from_str(copy.get()).map_err(|_| ())?;
            if copy.as_bytes() != bytes {
                return Err(());
            }
        }
        let revision = metadata.policy_revision.ok_or(())?;
        let raw = revision.get();
        if raw.len() > 16 || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(());
        }
        let revision = raw.parse::<u64>().map_err(|_| ())?;
        if revision > 9_007_199_254_740_991 {
            return Err(());
        }
        Ok(Some(Self { revision, token }))
    }
}

#[derive(Default)]
pub(super) struct State {
    generation: u64,
    token: Option<HeaderValue>,
    accepted: Option<Correction>,
    failures: u8,
    corrections: u8,
    min_poll_generation: u64,
    min_command_generation: u64,
}

pub(super) struct Attempt {
    pub generation: u64,
    pub token: Option<HeaderValue>,
}

#[derive(Clone)]
pub struct PollOrigin {
    pub(super) state: Weak<Mutex<State>>,
    pub(super) generation: u64,
}

impl State {
    pub fn snapshot(&self) -> Attempt {
        Attempt {
            generation: self.generation,
            token: self.token.clone(),
        }
    }

    pub fn refresh(
        &mut self,
        attempt: &Attempt,
        hint: Option<HeaderValue>,
        command_generation: Option<u64>,
    ) {
        let hint = hint.filter(|hint| attempt.token.as_ref() != Some(hint));
        if let Some(generation) = command_generation {
            if hint.is_none() || generation < self.min_command_generation {
                return;
            }
        } else {
            if attempt.generation < self.min_poll_generation {
                return;
            }
            self.min_poll_generation = attempt.generation + 1;
            self.failures = 0;
            self.corrections = 0;
        }
        if self.generation != attempt.generation {
            return;
        }
        self.generation += 1;
        if let Some(hint) = hint {
            self.token = Some(hint);
            self.min_command_generation = command_generation.unwrap_or(attempt.generation);
        }
    }

    pub fn fail(
        &mut self,
        attempt: &Attempt,
        correction: Option<Correction>,
        failed_destination: bool,
    ) {
        if attempt.generation < self.min_poll_generation
            || (correction.is_none()
                && (!failed_destination || self.generation != attempt.generation))
        {
            return;
        }
        self.generation += 1;
        self.min_poll_generation = self.generation;
        if let Some(correction) = correction {
            self.failures = 0;
            self.corrections += 1;
            let revision = correction.revision;
            match &self.accepted {
                Some(accepted) if correction.revision < accepted.revision => {}
                Some(accepted) if correction.revision == accepted.revision => {
                    self.token = (correction.token == accepted.token).then_some(correction.token);
                }
                _ => {
                    self.token = Some(correction.token.clone());
                    self.accepted = Some(correction);
                }
            }
            if self.corrections == 3 {
                self.token = None;
                self.corrections = 0;
            }
            if self.token.is_none()
                || self
                    .accepted
                    .as_ref()
                    .is_some_and(|accepted| accepted.revision == revision)
            {
                self.min_command_generation = self.generation;
            }
        } else if attempt.token.is_some() {
            self.failures += 1;
            if self.failures == 3 {
                self.token = None;
                self.failures = 0;
                self.min_command_generation = self.generation;
            }
        }
    }
}
