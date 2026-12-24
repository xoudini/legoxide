use crate::solver::ChallengeType;
use std::{
    error::Error as StdError,
    fmt::{self, Display, Formatter},
    io,
};

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Possible errors that could occur
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The CA answered with a problem document
    Server(Box<Problem>),
    /// The CA answered with an error that is not a problem document
    UnexpectedResponse {
        /// The HTTP status code of the response
        status: u16,
        /// The response body, truncated to 4096 bytes
        body: String,
    },
    /// No answer: the connection, TLS, a timeout
    Transport(TransportError),
    /// An answer that cannot be used: a missing header, a body that does not parse
    Protocol(Box<dyn StdError + Send + Sync>),
    /// Validation or issuance did not finish in time
    Timeout,
    /// An order needs at least one name
    NoNames,
    /// No solver added to the order answers a challenge type the CA offers for the name
    NoSolver {
        /// The name that cannot be validated
        name: String,
        /// The challenge types the CA offers for it
        offered: Vec<ChallengeType>,
    },
    /// A solver could not present its challenge. A failed cleanup is logged, not returned.
    Solver {
        /// The name the challenge is for
        name: String,
        /// The solver's error
        source: Box<dyn StdError + Send + Sync>,
    },
    /// The CA could not validate the challenge
    ChallengeFailed {
        /// The name the challenge is for
        name: String,
        /// The type of the challenge
        type_: ChallengeType,
        /// The CA's reason, if it gave one
        problem: Option<Box<Problem>>,
    },
    /// The order failed for a reason that is not one challenge
    OrderFailed(Option<Box<Problem>>),
    /// A key or a certificate that cannot be read or used
    Crypto(Box<dyn StdError + Send + Sync>),
    /// Account keys are ECDSA P-256; certificate keys are ECDSA P-256, P-384 or RSA
    UnsupportedKeyType,
    /// The external account binding HMAC is not Base64 URL-encoded without padding
    InvalidExternalAccountBindingHmac,
    /// A solver could not be set up
    InvalidSolverConfiguration {
        /// The solver's name
        name: &'static str,
        /// What is wrong
        error: Box<dyn StdError + Send + Sync>,
    },
    /// A key file could not be read or written
    Io(io::Error),
}

impl Display for Error {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Server(e) => write!(f, "server error: {e}"),
            Self::UnexpectedResponse { status, body } => write!(
                f,
                "unexpected response from the server (status {status}): {body}"
            ),
            Self::Transport(e) => write!(f, "request failed: {e}"),
            Self::Protocol(e) => write!(f, "unusable response from the server: {e}"),
            Self::Timeout => write!(f, "validation or issuance did not finish in time"),
            Self::NoNames => write!(f, "an order needs at least one name"),
            Self::NoSolver { name, offered } => write!(
                f,
                "no solver was added for the challenge types offered for {name}: {offered:?}"
            ),
            Self::Solver { name, source } => write!(
                f,
                "the solver could not present the challenge for {name}: {source}"
            ),
            Self::ChallengeFailed {
                name,
                type_,
                problem,
            } => {
                write!(f, "the {type_:?} challenge for {name} failed")?;
                if let Some(problem) = problem {
                    let detail = problem
                        .detail
                        .as_deref()
                        .unwrap_or_else(|| problem.type_.description());
                    write!(f, ": {} — {detail}", problem.type_.code())?;
                }
                Ok(())
            }
            Self::OrderFailed(Some(e)) => write!(f, "the order failed: {e}"),
            Self::OrderFailed(None) => write!(f, "the order failed, and the server gave no reason"),
            Self::Crypto(e) => write!(f, "crypto error: {e}"),
            Self::UnsupportedKeyType => write!(
                f,
                "unsupported key type: account keys are ECDSA P-256, certificate keys ECDSA P-256, \
                 P-384 or RSA"
            ),
            Self::InvalidExternalAccountBindingHmac => write!(
                f,
                "the external account binding HMAC is not Base64 URL-encoded without padding"
            ),
            Self::InvalidSolverConfiguration { name, error } => {
                write!(f, "invalid configuration for solver {name:?}: {error}")
            }
            Self::Io(e) => write!(f, "key file: {e}"),
        }
    }
}

impl StdError for Error {
    /// The first cause that [`Display`] does not already print.
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            Self::Protocol(e)
            | Self::Crypto(e)
            | Self::Solver { source: e, .. }
            | Self::InvalidSolverConfiguration { error: e, .. } => e.source(),
            Self::Io(e) => e.source(),
            _ => None,
        }
    }
}

impl From<TransportError> for Error {
    fn from(err: TransportError) -> Self {
        Self::Transport(err)
    }
}

/// A request that got no answer.
#[derive(Debug)]
pub struct TransportError {
    timeout: bool,
    connect: bool,
    message: String,
}

impl TransportError {
    /// Keeps `error` and its causes as text only, so that no other crate's error type is
    /// exposed. `connect` says whether it was the connection that failed.
    pub(crate) fn new(error: &(dyn StdError + 'static), connect: bool) -> Self {
        let chain: Vec<_> = std::iter::successors(Some(error), |error| (*error).source()).collect();
        let timed_out = |error: &&(dyn StdError + 'static)| {
            let io = error.downcast_ref::<io::Error>();
            io.is_some_and(|io| io.kind() == io::ErrorKind::TimedOut)
        };
        let messages: Vec<_> = chain.iter().map(ToString::to_string).collect();

        Self {
            timeout: chain.iter().any(timed_out),
            connect,
            message: messages.join(": "),
        }
    }

    /// Whether the request, or connecting for it, ran out of time.
    #[must_use]
    pub const fn is_timeout(&self) -> bool {
        self.timeout
    }

    /// Whether no connection could be made, so that nothing was sent.
    #[must_use]
    pub const fn is_connect(&self) -> bool {
        self.connect
    }
}

impl Display for TransportError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl StdError for TransportError {}

/// Reasons a certificate could be revoked for, from [RFC 5280 Section 5.3.1](https://www.rfc-editor.org/rfc/rfc5280#section-5.3.1).
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub enum RevocationReason {
    /// No reason given, which leaves no audit trail; prefer a specific reason.
    Unspecified,
    /// The certificate's private key is, or may be, in unauthorized hands.
    KeyCompromise,
    /// The issuing CA's private key is, or may be, in unauthorized hands.
    CaCompromise,
    /// The subject's affiliation with the organization named in the certificate has ended.
    AffiliationChanged,
    /// A replacement certificate has been issued for a reason not listed here.
    Superseded,
    /// The certificate's subject, or the issuing CA, has ceased operation.
    CessationOfOperation,
    /// A temporary revocation that can later be lifted with [`RevocationReason::RemoveFromCrl`].
    CertificateHold,
    /// Lifts a [`RevocationReason::CertificateHold`]; only used in delta CRLs.
    RemoveFromCrl,
    /// A privilege asserted by the certificate has been withdrawn.
    PrivilegeWithdrawn,
    /// The attribute authority that validated the certificate may be compromised.
    AaCompromise,
}

macro_rules! error_type {
    (
        $(
            #[doc=$doc:expr]
            $type:ident => $urn:expr
        ),+ $(,)?
    ) => {
        /// Standard error types as defined by [RFC 8555 Section 6.7](https://www.rfc-editor.org/rfc/rfc8555.html#section-6.7)
        ///
        /// Types outside the registry, such as the `invalidProfile` type used by Let's Encrypt,
        /// are [`ErrorType::Other`].
        #[derive(Clone, Debug, Eq, PartialEq)]
        #[non_exhaustive]
        pub enum ErrorType {
            $(
                #[doc=$doc]
                $type,
            )*
            /// A non-standard error occurred
            Other(String),
        }

        impl ErrorType {
            /// Get a description of the error type
            pub const fn description(&self) -> &'static str {
                match self {
                    $(
                        // `#[doc]` keeps the space that follows `///`.
                        Self::$type => $doc.trim_ascii_start(),
                    )*
                    Self::Other(_) => "A non-standard error",
                }
            }

            /// Get the full error code
            pub const fn code(&self) -> &str {
                match self {
                    $(
                        Self::$type => $urn,
                    )*
                    Self::Other(e) => e.as_str(),
                }
            }

            pub(crate) fn from_urn(urn: &str) -> Self {
                match urn {
                    $(
                        $urn => Self::$type,
                    )*
                    other => Self::Other(other.to_owned()),
                }
            }
        }
    };
}

error_type! {
    /// The request specified an account that does not exist
    AccountDoesNotExist => "urn:ietf:params:acme:error:accountDoesNotExist",
    /// The request specified a certificate that has already been revoked
    AlreadyRevoked => "urn:ietf:params:acme:error:alreadyRevoked",
    /// The CSR is unacceptable (e.g. due to a short key)
    BadCsr => "urn:ietf:params:acme:error:badCSR",
    /// The client sent an unacceptable anti-replay nonce
    BadNonce => "urn:ietf:params:acme:error:badNonce",
    /// The JWS was signed by a public key the server does not support
    BadPublicKey => "urn:ietf:params:acme:error:badPublicKey",
    /// The revocation reason provided is not allowed by the server
    BadRevocationReason => "urn:ietf:params:acme:error:badRevocationReason",
    /// The JWS was signed by an algorithm the server does not support
    BadSignatureAlgorithm => "urn:ietf:params:acme:error:badSignatureAlgorithm",
    /// Certificate Authority Authorization (CAA) records forbid the CA from issuing a certificate
    Caa => "urn:ietf:params:acme:error:caa",
    /// Specific error conditions are indicated in the `subproblems` array
    Compound => "urn:ietf:params:acme:error:compound",
    /// The server could not connect to the validation target
    Connection => "urn:ietf:params:acme:error:connection",
    /// There was a problem with a DNS query during identifier validation
    Dns => "urn:ietf:params:acme:error:dns",
    /// The request must include a value for the `externalAccountBinding` field
    ExternalAccountRequired => "urn:ietf:params:acme:error:externalAccountRequired",
    /// Response received didn't match the challenge's requirements
    IncorrectResponse => "urn:ietf:params:acme:error:incorrectResponse",
    /// A contact URL for an account was invalid
    InvalidContact => "urn:ietf:params:acme:error:invalidContact",
    /// The request message was invalid
    Malformed => "urn:ietf:params:acme:error:malformed",
    /// The request attempted to finalize an order that is not ready to be finalized
    OrderNotReady => "urn:ietf:params:acme:error:orderNotReady",
    /// The request exceeds a rate limit
    RateLimited => "urn:ietf:params:acme:error:rateLimited",
    /// The server will not issue certificates for the identifier
    RejectedIdentifier => "urn:ietf:params:acme:error:rejectedIdentifier",
    /// The server experienced an internal error
    ServerInternal => "urn:ietf:params:acme:error:serverInternal",
    /// The server received a TLS error during validation
    Tls => "urn:ietf:params:acme:error:tls",
    /// The client lacks sufficient authorization
    Unauthorized => "urn:ietf:params:acme:error:unauthorized",
    /// A contact URL for an account used an unsupported protocol scheme
    UnsupportedContact => "urn:ietf:params:acme:error:unsupportedContact",
    /// An identifier is of an unsupported type
    UnsupportedIdentifier => "urn:ietf:params:acme:error:unsupportedIdentifier",
    /// Visit the URL the problem names and take the actions specified there
    UserActionRequired => "urn:ietf:params:acme:error:userActionRequired",
}

/// A problem document: the CA's account of an error.
#[derive(Debug)]
#[non_exhaustive]
pub struct Problem {
    /// The type of error
    pub type_: ErrorType,
    /// A human-readable explanation specific to this occurrence of the problem.
    pub detail: Option<String>,
    /// The HTTP status code generated by the origin server for this occurrence of the problem.
    pub status: Option<u16>,
    /// The problems of single names, when there are several
    pub subproblems: Vec<SubProblem>,
}

/// One of several problems, typically of an [`ErrorType::Compound`] problem.
#[derive(Debug)]
#[non_exhaustive]
pub struct SubProblem {
    /// The type of error
    pub type_: ErrorType,
    /// A human-readable explanation specific to this occurrence of the problem.
    pub detail: Option<String>,
    /// The name the problem is about
    pub identifier: Option<String>,
}

/// Write the `{code}: {detail}` prologue shared by [`Problem`] and [`SubProblem`],
/// falling back to the type's description when the server sent no detail.
fn write_problem(f: &mut Formatter<'_>, type_: &ErrorType, detail: Option<&str>) -> fmt::Result {
    write!(
        f,
        "{}: {}",
        type_.code(),
        detail.unwrap_or_else(|| type_.description())
    )
}

impl Display for Problem {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write_problem(f, &self.type_, self.detail.as_deref())?;

        if let Some(status) = self.status {
            write!(f, " (status {status})")?;
        }

        for subproblem in &self.subproblems {
            write!(f, "; {subproblem}")?;
        }

        Ok(())
    }
}

impl StdError for Problem {}

impl Display for SubProblem {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write_problem(f, &self.type_, self.detail.as_deref())?;

        if let Some(identifier) = &self.identifier {
            write!(f, " for {identifier}")?;
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, ErrorType, Problem, SubProblem, TransportError};
    use crate::solver::ChallengeType;
    use std::{error::Error as StdError, fmt, io};

    fn problem() -> Problem {
        Problem {
            type_: ErrorType::RejectedIdentifier,
            detail: Some("identifier is blocked".to_owned()),
            status: Some(400),
            subproblems: Vec::new(),
        }
    }

    #[test]
    fn server_display_includes_the_problem_document() {
        let error = Error::Server(Box::new(problem()));

        assert_eq!(
            error.to_string(),
            "server error: urn:ietf:params:acme:error:rejectedIdentifier: identifier is blocked (status 400)"
        );
    }

    #[test]
    fn a_problem_falls_back_to_the_description_and_appends_its_subproblems() {
        let subproblem = |type_, detail: &str, identifier: Option<&str>| SubProblem {
            type_,
            detail: Some(detail.to_owned()),
            identifier: identifier.map(str::to_owned),
        };
        let problem = Problem {
            type_: ErrorType::Compound,
            detail: None,
            status: None,
            subproblems: vec![
                subproblem(
                    ErrorType::RejectedIdentifier,
                    "identifier is blocked",
                    Some("blocked.example"),
                ),
                subproblem(ErrorType::Malformed, "bad request", None),
            ],
        };

        assert_eq!(
            problem.to_string(),
            "urn:ietf:params:acme:error:compound: \
             Specific error conditions are indicated in the `subproblems` array; \
             urn:ietf:params:acme:error:rejectedIdentifier: identifier is blocked for blocked.example; \
             urn:ietf:params:acme:error:malformed: bad request"
        );
    }

    #[test]
    fn an_error_type_outside_the_registry_keeps_its_urn() {
        let known = ErrorType::from_urn("urn:ietf:params:acme:error:badNonce");
        let unknown = ErrorType::from_urn("urn:ietf:params:acme:error:invalidProfile");

        assert_eq!(known, ErrorType::BadNonce);
        assert_eq!(known.code(), "urn:ietf:params:acme:error:badNonce");
        assert_eq!(
            unknown,
            ErrorType::Other("urn:ietf:params:acme:error:invalidProfile".to_owned())
        );
        assert_eq!(unknown.code(), "urn:ietf:params:acme:error:invalidProfile");
    }

    #[test]
    fn a_cause_is_printed_or_returned_as_the_source_but_not_both() {
        let transport = TransportError::new(&io::Error::other("the cause"), false);
        let printed = [
            Error::Server(Box::new(problem())),
            Error::OrderFailed(Some(Box::new(problem()))),
            Error::Solver {
                name: "example.com".to_owned(),
                source: "the cause".into(),
            },
            Error::Protocol("the cause".into()),
            Error::Crypto("the cause".into()),
            Error::Io(io::Error::other("the cause")),
            transport.into(),
        ];
        for error in printed {
            let message = error.to_string();
            assert!(
                message.contains("identifier is blocked") || message.contains("the cause"),
                "{message}"
            );
            assert!(error.source().is_none(), "{message}");
        }
    }

    #[test]
    fn a_connection_that_runs_out_of_time_is_both_a_timeout_and_a_failed_connection() {
        /// A failed connection as hyper-util reports it: the reason is a cause.
        #[derive(Debug)]
        struct Connect(io::Error);

        impl fmt::Display for Connect {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("tcp connect error")
            }
        }

        impl StdError for Connect {
            fn source(&self) -> Option<&(dyn StdError + 'static)> {
                Some(&self.0)
            }
        }

        let timed_out = Connect(io::Error::new(
            io::ErrorKind::TimedOut,
            "deadline has elapsed",
        ));
        let refused = Connect(io::Error::from(io::ErrorKind::ConnectionRefused));

        let timed_out = TransportError::new(&timed_out, true);
        let refused = TransportError::new(&refused, true);

        assert!(timed_out.is_timeout() && timed_out.is_connect());
        assert_eq!(
            timed_out.to_string(),
            "tcp connect error: deadline has elapsed"
        );
        assert!(!refused.is_timeout() && refused.is_connect());
    }

    #[cfg(feature = "dns-01")]
    #[test]
    fn a_printed_cause_passes_its_own_source_on() {
        use crate::solver::dns::PropagationError;

        let error = Error::Solver {
            name: "example.com".to_owned(),
            source: Box::new(PropagationError::Resolve("no route".into())),
        };

        assert!(error.to_string().contains("nameservers"), "{error}");
        assert_eq!(error.source().unwrap().to_string(), "no route");
    }

    #[test]
    fn challenge_errors_name_the_domain() {
        let failed = Error::ChallengeFailed {
            name: "example.com".to_owned(),
            type_: ChallengeType::Http01,
            problem: Some(Box::new(problem())),
        };
        let unsolvable = Error::NoSolver {
            name: "*.example.com".to_owned(),
            offered: vec![ChallengeType::Dns01],
        };

        assert_eq!(
            failed.to_string(),
            "the Http01 challenge for example.com failed: \
             urn:ietf:params:acme:error:rejectedIdentifier — identifier is blocked"
        );
        assert_eq!(
            unsolvable.to_string(),
            "no solver was added for the challenge types offered for *.example.com: [Dns01]"
        );
    }

    #[test]
    fn unexpected_response_display_includes_status_and_body() {
        let error = Error::UnexpectedResponse {
            status: 502,
            body: "<html>bad gateway</html>".to_owned(),
        };

        let message = error.to_string();
        assert!(message.contains("502"), "{message}");
        assert!(message.contains("<html>bad gateway</html>"), "{message}");
        assert!(error.source().is_none());
    }
}
