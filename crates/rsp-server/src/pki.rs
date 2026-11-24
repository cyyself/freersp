//! Server-side PKI: trusted CIs and DPauth/DPpb credential sets.

use crate::config::{CredentialConfig, DsCredentialConfig, PkiConfig};
use anyhow::{bail, Context, Result};
use rsp_crypto::cert::{check_ci_certificate, oid, verify_chain, Certificate};
use rsp_crypto::SigningKey;
use std::path::{Path, PathBuf};

/// One DPauth + DPpb pair issued by one CI.
pub struct Credential {
    pub name: String,
    pub dpauth: Certificate,
    pub dpauth_key: SigningKey,
    pub dppb: Certificate,
    pub dppb_key: SigningKey,
    /// SubjectKeyIdentifier of the issuing CI.
    pub ci_ski: Vec<u8>,
}

pub struct ServerPki {
    pub cis: Vec<Certificate>,
    pub credentials: Vec<Credential>,
    /// The SM-DS's DSauth credentials.
    pub ds_credentials: Vec<DsCredential>,
}

/// One DSauth certificate and key (SM-DS, ES11), issued by one CI.
pub struct DsCredential {
    pub name: String,
    pub dsauth: Certificate,
    pub dsauth_key: SigningKey,
    pub ci_ski: Vec<u8>,
}

/// What credential selection needs to know.
pub trait IssuedBy {
    fn ci_ski(&self) -> &[u8];
}

impl IssuedBy for Credential {
    fn ci_ski(&self) -> &[u8] {
        &self.ci_ski
    }
}

impl IssuedBy for DsCredential {
    fn ci_ski(&self) -> &[u8] {
        &self.ci_ski
    }
}

fn cert_files(path: &Path) -> Result<Vec<PathBuf>> {
    if path.is_dir() {
        let mut v: Vec<PathBuf> = std::fs::read_dir(path)
            .with_context(|| format!("reading {}", path.display()))?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| matches!(p.extension().and_then(|e| e.to_str()), Some("der" | "pem" | "crt")))
            .collect();
        v.sort();
        Ok(v)
    } else {
        Ok(vec![path.to_path_buf()])
    }
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap_or_default()
}

impl ServerPki {
    pub fn load(cfg: &PkiConfig) -> Result<ServerPki> {
        if cfg.brainpool {
            bail!("pki.brainpool / --brainpool: Brainpool curves are not supported by this build (NIST P-256 only)");
        }
        let mut ci_paths: Vec<PathBuf> = cfg.ci_certs.clone();
        let mut creds: Vec<CredentialConfig> = cfg.credentials.clone();
        if let Some(d) = &cfg.osmo_certs_dir {
            ci_paths.push(d.join("CertificateIssuer"));
            creds.push(CredentialConfig {
                name: "osmo-nist".into(),
                dpauth_cert: d.join("DPauth/CERT_S_SM_DPauth_ECDSA_NIST.der"),
                dpauth_key: d.join("DPauth/SK_S_SM_DPauth_ECDSA_NIST.pem"),
                dppb_cert: d.join("DPpb/CERT_S_SM_DPpb_ECDSA_NIST.der"),
                dppb_key: d.join("DPpb/SK_S_SM_DPpb_ECDSA_NIST.pem"),
            });
        }
        let mut cis: Vec<Certificate> = Vec::new();
        for p in &ci_paths {
            for f in cert_files(p)? {
                let c = Certificate::from_file(s(&f)).with_context(|| format!("loading CI certificate {}", f.display()))?;
                if c.p256_key().is_err() {
                    tracing::warn!("skipping CI certificate {} (curve {} not supported)", f.display(), c.curve);
                    continue;
                }
                check_ci_certificate(&c).with_context(|| format!("CI certificate {}", f.display()))?;
                if cis.iter().any(|x| x.subject_key_id == c.subject_key_id) {
                    continue;
                }
                tracing::info!("trusted CI {} (SKI {})", c.subject, c.ski_hex());
                cis.push(c);
            }
        }
        if cis.is_empty() {
            bail!("no CI certificates configured (pki.ci_certs or pki.osmo_certs_dir)");
        }
        let mut credentials = Vec::new();
        for cc in &creds {
            let cred = Self::load_credential(cc, &cis).with_context(|| format!("credential set {:?}", cc.name))?;
            tracing::info!("credential set {} for CI {}", cred.name, hex::encode_upper(&cred.ci_ski));
            credentials.push(cred);
        }
        if credentials.is_empty() {
            bail!("no DPauth/DPpb credential sets configured ([[pki.credentials]] or pki.osmo_certs_dir)");
        }
        let mut ds_credentials = Vec::new();
        for dc in &cfg.ds_credentials {
            let cred = Self::load_ds_credential(dc, &cis).with_context(|| format!("SM-DS credential {:?}", dc.name))?;
            tracing::info!("SM-DS credential {} for CI {}", cred.name, hex::encode_upper(&cred.ci_ski));
            ds_credentials.push(cred);
        }
        Ok(ServerPki { cis, credentials, ds_credentials })
    }

    fn load_ds_credential(dc: &DsCredentialConfig, cis: &[Certificate]) -> Result<DsCredential> {
        let dsauth = Certificate::from_file(s(&dc.dsauth_cert))?;
        let dsauth_key = SigningKey::from_file(s(&dc.dsauth_key))?;
        if !dsauth.has_policy(oid::RSP_ROLE_DS_AUTH) {
            bail!("{} is not a DSauth certificate (missing id-rspRole-ds-auth-v2 policy)", dc.dsauth_cert.display());
        }
        if dsauth_key.verifying_key() != *dsauth.p256_key()? {
            bail!("DSauth key does not match its certificate");
        }
        let ci = cis
            .iter()
            .find(|c| c.subject_key_id.is_some() && c.subject_key_id == dsauth.authority_key_id)
            .with_context(|| format!("no configured CI with SKI {} (DSauth's authority key id)", dsauth.aki_hex()))?;
        verify_chain(&dsauth, &[], ci).context("DSauth does not chain to its CI")?;
        if dsauth.is_expired_at(crate::util::now() as u64) {
            tracing::warn!("DSauth certificate {} is outside its validity period", dsauth.subject);
        }
        Ok(DsCredential { name: dc.name.clone(), ci_ski: ci.subject_key_id.clone().unwrap(), dsauth, dsauth_key })
    }

    pub fn ds_credential(&self, name: &str) -> Option<&DsCredential> {
        self.ds_credentials.iter().find(|c| c.name == name)
    }

    /// Choose the SM-DS credential for a session (as [`ServerPki::select`]).
    pub fn select_ds(&self, signing: &[Vec<u8>], verification: &[Vec<u8>]) -> Result<&DsCredential, SelectError> {
        self.pick(&self.ds_credentials, signing, verification)
    }

    fn load_credential(cc: &CredentialConfig, cis: &[Certificate]) -> Result<Credential> {
        let dpauth = Certificate::from_file(s(&cc.dpauth_cert))?;
        let dppb = Certificate::from_file(s(&cc.dppb_cert))?;
        let dpauth_key = SigningKey::from_file(s(&cc.dpauth_key))?;
        let dppb_key = SigningKey::from_file(s(&cc.dppb_key))?;
        if !dpauth.has_policy(oid::RSP_ROLE_DP_AUTH) {
            bail!("{} is not a DPauth certificate (missing id-rspRole-dp-auth-v2 policy)", cc.dpauth_cert.display());
        }
        if !dppb.has_policy(oid::RSP_ROLE_DP_PB) {
            bail!("{} is not a DPpb certificate (missing id-rspRole-dp-pb-v2 policy)", cc.dppb_cert.display());
        }
        if dpauth_key.verifying_key() != *dpauth.p256_key()? {
            bail!("DPauth key does not match its certificate");
        }
        if dppb_key.verifying_key() != *dppb.p256_key()? {
            bail!("DPpb key does not match its certificate");
        }
        let ci = cis
            .iter()
            .find(|c| c.subject_key_id.is_some() && c.subject_key_id == dpauth.authority_key_id)
            .with_context(|| format!("no configured CI with SKI {} (DPauth's authority key id)", dpauth.aki_hex()))?;
        verify_chain(&dpauth, &[], ci).context("DPauth does not chain to its CI")?;
        verify_chain(&dppb, &[], ci).context("DPpb does not chain to the DPauth's CI")?;
        if dpauth.san_registered_id.is_none() {
            tracing::warn!("DPauth certificate has no SM-DP+ OID (subjectAltName registeredID)");
        }
        let now = crate::util::now() as u64;
        for (what, c) in [("DPauth", &dpauth), ("DPpb", &dppb)] {
            if c.is_expired_at(now) {
                tracing::warn!("{what} certificate {} is outside its validity period", c.subject);
            }
        }
        Ok(Credential { name: cc.name.clone(), ci_ski: ci.subject_key_id.clone().unwrap(), dpauth, dpauth_key, dppb, dppb_key })
    }

    pub fn ci_by_ski(&self, ski: &[u8]) -> Option<&Certificate> {
        self.cis.iter().find(|c| c.subject_key_id.as_deref() == Some(ski))
    }

    pub fn credential(&self, name: &str) -> Option<&Credential> {
        self.credentials.iter().find(|c| c.name == name)
    }

    /// Choose the credential set for a session.  Its DPauth/DPpb must chain
    /// to a CI the eUICC can verify (`euiccCiPKIdListForVerification`), and
    /// the eUICC must be able to sign with a chain to that same CI
    /// (`euiccCiPKIdListForSigning`, in the eUICC's order of preference),
    /// since the session uses one CI for both directions.
    pub fn select(&self, signing: &[Vec<u8>], verification: &[Vec<u8>]) -> Result<&Credential, SelectError> {
        self.pick(&self.credentials, signing, verification)
    }

    fn pick<'a, T: IssuedBy>(&self, creds: &'a [T], signing: &[Vec<u8>], verification: &[Vec<u8>]) -> Result<&'a T, SelectError> {
        let verifiable: Vec<&T> = creds.iter().filter(|c| verification.iter().any(|v| v.as_slice() == c.ci_ski())).collect();
        if verifiable.is_empty() {
            return Err(SelectError::NoVerificationChain);
        }
        signing
            .iter()
            .filter(|p| self.ci_by_ski(p).is_some())
            .find_map(|p| verifiable.iter().find(|c| c.ci_ski() == p.as_slice()).copied())
            .ok_or(SelectError::NoSigningCi)
    }
}

/// Why no credential set fits an eUICC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectError {
    /// No DPauth chains to a CI in euiccCiPKIdListForVerification (`8.8.4/3.7`).
    NoVerificationChain,
    /// None of euiccCiPKIdListForSigning matches a usable CI (`8.8.2/3.1`).
    NoSigningCi,
}
