use modorch::FrameworkError;
use thiserror::Error;

pub type BastionResult<T> = Result<T, BastionError>;

#[derive(Debug, Error)]
pub enum BastionError {
    #[error("configuration error: {0}")]
    Config(String),
    #[error("authentication failed: {0}")]
    Unauthorized(String),
    #[error("permission denied: {0}")]
    Forbidden(String),
    #[error("resource not found: {0}")]
    NotFound(String),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("bad request: {0}")]
    BadRequest(String),
    #[error("rate limited: {0}")]
    RateLimited(String),
    #[error("host key mismatch for asset {asset_id}: expected {expected}, got {actual}")]
    HostKeyMismatch {
        asset_id: String,
        expected: String,
        actual: String,
    },
    #[error("vault crypto error: {0}")]
    Crypto(String),
    #[error("database error: {0}")]
    Database(String),
    #[error("ssh error: {0}")]
    Ssh(String),
    #[error("sftp error: {0}")]
    Sftp(String),
    #[error("payload too large: {0}")]
    PayloadTooLarge(String),
    #[error("internal error: {0}")]
    Internal(String),
}

impl BastionError {
    pub fn from_sqlx_write(context: &str, err: sqlx::Error) -> Self {
        if let sqlx::Error::Database(ref db_err) = err
            && (db_err.is_unique_violation() || db_err.is_foreign_key_violation())
        {
            return Self::Conflict(format!("{context}: {err}"));
        }
        Self::Database(format!("{context}: {err}"))
    }
}

impl From<sqlx::Error> for BastionError {
    fn from(err: sqlx::Error) -> Self {
        match err {
            sqlx::Error::RowNotFound => Self::NotFound("record not found".into()),
            other => Self::Database(other.to_string()),
        }
    }
}

impl From<FrameworkError> for BastionError {
    fn from(err: FrameworkError) -> Self {
        match err {
            FrameworkError::InvalidConfig(msg) => Self::Config(msg),
            FrameworkError::ServiceUnavailable(msg) => {
                Self::Internal(format!("service unavailable: {msg}"))
            }
            other => Self::Internal(other.to_string()),
        }
    }
}

impl From<BastionError> for FrameworkError {
    fn from(err: BastionError) -> Self {
        match err {
            BastionError::Config(msg) | BastionError::BadRequest(msg) => {
                FrameworkError::InvalidConfig(msg)
            }
            other => FrameworkError::InvalidConfig(other.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::BastionError;

    #[test]
    fn from_sqlx_write_maps_only_constraint_violations_to_conflict() {
        let non_constraint =
            BastionError::from_sqlx_write("write failed", sqlx::Error::PoolTimedOut);
        assert!(matches!(non_constraint, BastionError::Database(_)));

        let not_found = BastionError::from_sqlx_write("write failed", sqlx::Error::RowNotFound);
        assert!(matches!(not_found, BastionError::Database(_)));
    }
}
