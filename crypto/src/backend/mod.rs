pub mod default;
pub mod fips;

use crate::error::Result;
use crate::keys::KeyHandle;
use crate::suite::{AeadAlg, HashAlg, KemAlg, KeyType, MacAlg, SigAlg, Suite};
use zeroize::Zeroizing;

pub use crate::backend::default::DefaultBackend;
pub use crate::backend::fips::FipsBackend;

pub trait Backend: Send + Sync + 'static {
    fn name(&self) -> &'static str;
    fn approved_mode(&self) -> bool;
    fn supports(&self, suite: &Suite) -> bool;

    fn aead(&self, alg: AeadAlg, key: &[u8]) -> Result<Box<dyn Aead>>;
    fn hash(&self, alg: HashAlg) -> Result<Box<dyn Hasher>>;
    fn mac(&self, alg: MacAlg, key: &[u8]) -> Result<Box<dyn Mac>>;
    fn hkdf(
        &self,
        alg: HashAlg,
        salt: &[u8],
        ikm: &[u8],
        info: &[u8],
        out: &mut [u8],
    ) -> Result<()>;
    fn kem(&self, alg: KemAlg) -> Result<Box<dyn Kem>>;
    fn verify(&self, alg: SigAlg, public_key: &[u8], msg: &[u8], sig: &[u8]) -> Result<()>;
    fn generate_key(&self, kt: KeyType) -> Result<Box<dyn KeyHandle>>;
    fn fill_random(&self, out: &mut [u8]) -> Result<()>;

    fn noise_resolver(
        &self,
        static_key: Option<&dyn KeyHandle>,
        suite: &Suite,
    ) -> Box<dyn snow::resolvers::CryptoResolver + Send + Sync>;
}

pub trait Aead: Send {
    fn seal(&self, nonce: &[u8; 12], aad: &[u8], pt: &[u8]) -> Vec<u8>;
    fn open(&self, nonce: &[u8; 12], aad: &[u8], ct: &[u8]) -> Result<Vec<u8>>;
}

pub trait Hasher: Send {
    fn update(&mut self, data: &[u8]);
    fn finalize(self: Box<Self>) -> Vec<u8>;
}

pub trait Mac: Send {
    fn update(&mut self, data: &[u8]);
    fn finalize(self: Box<Self>) -> Vec<u8>;
}

pub trait Kem: Send {
    fn keypair(&self) -> Result<(Vec<u8>, Box<dyn KemSecret>)>;
    fn encapsulate(&self, pk: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)>;
}

pub trait KemSecret: Send {
    fn decapsulate(self: Box<Self>, ct: &[u8]) -> Result<Zeroizing<Vec<u8>>>;
}
