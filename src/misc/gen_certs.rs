//! Utilities to generate test certificates features ML_KEM_XXX_IPD keys signed with ML_DSA_44_IPD

use elliptic_curve::sec1::ToSec1Point;
use log::error;
#[allow(deprecated)]
use ml_kem::ExpandedKeyEncoding;
use ml_kem::TryKeyInit;
use ml_kem::array::ArrayN;
use ml_kem::{FromSeed, KeyExport};
use rand_core::Rng;
use std::{
    fs::File,
    io::Write,
    path::Path,
    str::FromStr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use cipher::rand_core::CryptoRng;
use ml_kem::{
    ArraySize, B32, Kem, MlKem512, MlKem768, MlKem1024,
    array::Array,
    kem::{Decapsulate, Encapsulate},
};
use rsa::pkcs1::EncodeRsaPublicKey;

use const_oid::{
    DynAssociatedOid,
    db::fips203::{ID_ALG_ML_KEM_512, ID_ALG_ML_KEM_768, ID_ALG_ML_KEM_1024},
};
use der::{
    Encode,
    asn1::{BitString, OctetString, UtcTime},
};

use spki::{AlgorithmIdentifier, AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use x509_cert::{
    Certificate,
    builder::{Builder, CertificateBuilder, profile::cabf::Root},
    name::Name,
    request::{CertReq, RequestBuilder},
    serial_number::SerialNumber,
    time::{Time, Validity},
};

use pqckeys::{
    oak::{OneAsymmetricKey, PrivateKey},
    pqc_oids::*,
};

use crate::asn1::utils::kem_combiner;
use crate::error::Error;
use crate::misc::algs::KemAlgorithms::{
    MlKem512 as OtherMlKem512, MlKem768 as OtherMlKem768, MlKem1024 as OtherMlKem1024,
};
use crate::misc::algs::{KemAlgorithms, SigAlgorithms};
use crate::pqc::signature::PqcSignature;
use crate::pqc::signer::PqcSigner;
use crate::{
    asn1::{
        EcPrivateKey, EcPrivateKeyVersion,
        private_key::{
            MlKem512Both, MlKem512Expanded, MlKem512PrivateKey, MlKem768Both, MlKem768Expanded,
            MlKem768PrivateKey, MlKem1024Both, MlKem1024Expanded, MlKem1024PrivateKey, MlKemSeed,
        },
    },
    comp_encap_ecdh, comp_encap_rsa,
    misc::{builder_profiles::KemCert, ecdh::EcdhKem, rsa::RsaKem},
};

/// Buffer to hex conversion for logging
pub fn buffer_to_hex(buffer: &[u8]) -> String {
    std::str::from_utf8(&subtle_encoding::hex::encode_upper(buffer))
        .unwrap_or_default()
        .to_string()
}

/// Get Validity with current time as not before and not after set to current time plus the provided number or years
fn get_validity(years: i8) -> crate::error::Result<Validity> {
    let years_duration = Duration::from_secs(365 * 24 * 60 * 60 * years as u64);
    let years_time = match SystemTime::now().checked_add(years_duration) {
        Some(yt) => yt,
        None => return Err(Error::Unrecognized),
    };

    Ok(Validity::new(
        Time::UtcTime(UtcTime::from_unix_duration(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default(),
        )?),
        Time::UtcTime(UtcTime::from_unix_duration(
            years_time.duration_since(UNIX_EPOCH).unwrap_or_default(),
        )?),
    ))
}

/// Return a random SerialNumber value
fn get_random_serial() -> crate::error::Result<SerialNumber> {
    let mut serial = [0u8; 20];
    rand::rng().fill_bytes(&mut serial);
    serial[0] = 0x01;
    Ok(SerialNumber::new(&serial)?)
}

/// Generate a fresh key pair and a signed PKCS #10 CertificationRequest for it
pub fn generate_csr(sig: &SigAlgorithms) -> crate::error::Result<(PqcSigner, CertReq)> {
    let signer = sig.generate_key_pair()?;
    let dn_str = format!("cn={} EE,o=Test,c=US", sig.filename());
    let subject = Name::from_str(&dn_str)?;
    let builder = RequestBuilder::new(subject)?;
    let csr = builder.build::<_, PqcSignature>(&signer)?;
    Ok((signer, csr))
}

/// Generate a new self-signed trust anchor certificate containing an ML_DSA_44_IPD key
pub fn generate_ta(sig: &SigAlgorithms) -> crate::error::Result<(PqcSigner, Certificate)> {
    let signer = sig.generate_key_pair()?;
    let ca_pk_bytes = signer.public_key();

    let spki_algorithm = AlgorithmIdentifierOwned {
        oid: signer.spki_oid(),
        parameters: None, // Params absent for Dilithium keys per draft-ietf-lamps-dilithium-certificates-02 section 7
    };
    let ee_spki = SubjectPublicKeyInfoOwned {
        algorithm: spki_algorithm,
        subject_public_key: BitString::from_bytes(&ca_pk_bytes)?,
    };

    let dn_str = format!("cn={} TA,o=Test,c=US", sig.filename());
    let dn = Name::from_str(&dn_str)?;

    // todo - make a profile a la old Leaf
    let profile = Root::new(false, dn)?;

    let builder =
        CertificateBuilder::new(profile, get_random_serial()?, get_validity(10)?, ee_spki)?;

    let ca_cert = builder.build(&signer)?;

    Ok((signer, ca_cert))
}

pub fn rand<L: ArraySize>(rng: &mut impl CryptoRng) -> Array<u8, L> {
    let mut val = Array::default();
    rng.fill_bytes(&mut val);
    val
}

fn get_seed(d: &B32, z: &B32) -> Vec<u8> {
    let mut seed = vec![];
    seed.append(&mut d.to_vec());
    seed.append(&mut z.to_vec());
    seed
}

/// Macro to generate a fresh KEM keypair and an end entity certificate containing a KEM key signed using ML_DSA_44_IPD
macro_rules! generate_kem_cert {
    ($signer:ident, $cert:ident, $keypair:expr, $alg:ident) => {{
        let mut rng = rand::rng();
        let d_bytes: B32 = rand(&mut rng);
        let z_bytes: B32 = rand(&mut rng);
        let d = ArrayN::<u8, 32>::try_from(d_bytes).unwrap();
        let z = ArrayN::<u8, 32>::try_from(z_bytes).unwrap();
        let (ee_sk, ee_pk) = $keypair(&d.concat(z));
        let cert = generate_ml_kem_cert(&$signer, &$cert, ee_pk.to_bytes().as_slice(), $alg)?;
        Ok((ee_pk, ee_sk, cert, get_seed(&d, &z)))
    }};
}

macro_rules! generate_composite_rsa_key {
    ($keypair:expr, $trad_size:expr) => {{
        let mut rng = rand::rng();
        let d_bytes: B32 = rand(&mut rng);
        let z_bytes: B32 = rand(&mut rng);
        let d = ArrayN::<u8, 32>::try_from(d_bytes).unwrap();
        let z = ArrayN::<u8, 32>::try_from(z_bytes).unwrap();
        let (_ee_sk, ee_pk) = $keypair(&d.concat(z));
        let rsa_priv = RsaKem::keygen($trad_size)?;
        let rsa_pub = rsa_priv.to_public_key().to_pkcs1_der().unwrap().to_vec();
        let mut composite_pub_key = vec![];
        composite_pub_key.append(&mut ee_pk.to_bytes().as_slice().to_vec());
        composite_pub_key.append(&mut rsa_pub.clone());

        let mut mlkem = vec![];
        mlkem.append(&mut d.to_vec());
        mlkem.append(&mut z.to_vec());
        let mut rsa = rsa_priv.to_pkcs1_der().unwrap();
        let mut composite_sk = vec![];
        composite_sk.append(&mut mlkem);
        composite_sk.append(&mut rsa);
        (composite_sk, composite_pub_key, d, z)
    }};
}

macro_rules! generate_composite_ecdh_key {
    ($keypair:expr, $ec:ty) => {{
        let mut rng = rand::rng();
        let d_bytes: B32 = rand(&mut rng);
        let z_bytes: B32 = rand(&mut rng);
        let d = ArrayN::<u8, 32>::try_from(d_bytes).unwrap();
        let z = ArrayN::<u8, 32>::try_from(z_bytes).unwrap();
        let (_ee_sk, ee_pk) = $keypair(&d.concat(z));
        let ee_sk = EcdhKem::<$ec>::keygen().unwrap();
        let ec_pk = ee_sk.to_public_key();
        let ec_pub = ec_pk.to_sec1_point(false).as_bytes().to_vec();

        let mut composite_pub_key = vec![];
        composite_pub_key.append(&mut ee_pk.to_bytes().as_slice().to_vec());
        composite_pub_key.append(&mut ec_pub.clone());

        let mut mlkem = vec![];
        mlkem.append(&mut d.to_vec());
        mlkem.append(&mut z.to_vec());
        let ecdsa = ee_sk.to_bytes().unwrap();
        let mut composite_sk = vec![];
        composite_sk.append(&mut mlkem);

        let ec_priv = EcPrivateKey {
            version: EcPrivateKeyVersion::V1,
            private_key: OctetString::new(ecdsa)?,
            parameters: ee_sk.oid(),
            public_key: None,
        };
        let mut ec_priv_bytes = ec_priv.to_der().unwrap();
        composite_sk.append(&mut ec_priv_bytes);
        (composite_sk, composite_pub_key, d, z)
    }};
}
pub fn generate_ml_kem_cert(
    signer: &PqcSigner,
    cert: &Certificate,
    ee_pk_bytes: &[u8],
    alg: KemAlgorithms,
) -> crate::error::Result<Certificate> {
    let oid = match alg {
        OtherMlKem512 => ID_ALG_ML_KEM_512,
        OtherMlKem768 => ID_ALG_ML_KEM_768,
        OtherMlKem1024 => ID_ALG_ML_KEM_1024,
        KemAlgorithms::MlKem768Rsa2048Sha3_256 => ID_MLKEM768_RSA2048_SHA3_256,
        KemAlgorithms::MlKem768Rsa3072Sha3_256 => ID_MLKEM768_RSA3072_SHA3_256,
        KemAlgorithms::MlKem768Rsa4096Sha3_256 => ID_MLKEM768_RSA4096_SHA3_256,
        KemAlgorithms::MlKem1024Rsa3072Sha3_256 => ID_MLKEM1024_RSA3072_SHA3_256,
        KemAlgorithms::MlKem768X25519Sha3_256 => ID_MLKEM768_X25519_SHA3_256,
        KemAlgorithms::MlKem768EcdhP256Sha3_256 => ID_MLKEM768_ECDH_P256_SHA3_256,
        KemAlgorithms::MlKem768EcdhP384Sha3_256 => ID_MLKEM768_ECDH_P384_SHA3_256,
        KemAlgorithms::MlKem1024EcdhP384Sha3_256 => ID_MLKEM1024_ECDH_P384_SHA3_256,
        KemAlgorithms::MlKem1024X448Sha3_256 => ID_MLKEM1024_X448_SHA3_256,
        KemAlgorithms::MlKem1024EcdhP521Sha3_256 => ID_MLKEM1024_ECDH_P521_SHA3_256,
    };

    let spki_algorithm = AlgorithmIdentifierOwned {
        oid,
        parameters: None, // Params absent for Kyber keys per draft-ietf-lamps-mlkem-certificates-02 section 4
    };
    let ca_spki = SubjectPublicKeyInfoOwned {
        algorithm: spki_algorithm,
        subject_public_key: BitString::from_bytes(ee_pk_bytes)?,
    };

    let dn_str = format!("cn={alg} EE,o=Test,c=US");
    let dn = Name::from_str(&dn_str)?;

    let profile = KemCert {
        issuer: cert.tbs_certificate().subject().clone(),
        subject: dn,
    };

    let builder =
        CertificateBuilder::new(profile, get_random_serial()?, get_validity(5)?, ca_spki)?;

    Ok(builder.build(signer)?)
}

fn encode_kem_private_key(
    kem: &KemAlgorithms,
    private_key_bytes: &[u8],
) -> crate::error::Result<Vec<u8>> {
    let oak_leaf_seed = OneAsymmetricKey {
        version: pqckeys::oak::Version::V1, // V1 per rfc5958 section 2
        private_key_alg: AlgorithmIdentifier {
            oid: kem.oid(),
            parameters: None, // Params absent for Kyber keys per draft-ietf-lamps-mlkem-certificates-02 section 6
        },
        private_key: PrivateKey::new(private_key_bytes)?,
        attributes: None,
        public_key: None,
    };
    Ok(oak_leaf_seed.to_der()?)
}

/// Generate new dilithium TA and end-entity KEM certificate based on KemriToyArgs with files output to the given output folder
// todo - fix
#[allow(unused_variables)]
pub fn generate_pki(
    kem: &KemAlgorithms,
    output_folder: &Path,
) -> crate::error::Result<Certificate> {
    let (signer, ta_cert) = match generate_ta(&SigAlgorithms::MlDsa44) {
        Ok((signer, ta_cert)) => (signer, ta_cert),
        Err(e) => {
            error!("Failed to generate TA cert: {e:?}");
            return Err(e);
        }
    };
    let mut ta_file = File::create(output_folder.join("ta.der"))?;
    let _ = ta_file.write_all(&signer.private_key());

    let mut ta_file = File::create(output_folder.join("ta.der"))?;
    let _ = ta_file.write_all(&ta_cert.to_der()?);

    let rng = rand::rng();
    let (private_key_bytes, new_cert, seed, ct, ss) = match kem {
        OtherMlKem512 => {
            let (ee_public_key, ee_secret_key, ee_cert, seed) =
                match generate_kem_cert!(signer, ta_cert, MlKem512::from_seed, OtherMlKem512) {
                    Ok((ee_public_key, ee_secret_key, ee_cert, seed)) => {
                        (ee_public_key, ee_secret_key, ee_cert, seed)
                    }
                    Err(e) => {
                        error!("Failed to generate KEM certificate: {e:?}");
                        return Err(e);
                    }
                };
            let (ct, ss) = ee_public_key.encapsulate();
            let ss2 = ee_secret_key.decapsulate(&ct);
            assert_eq!(ss, ss2);

            (
                // to_bytes() is the 64-byte seed in ml-kem 0.3; this slot is the expanded key
                #[allow(deprecated)]
                Some(ee_secret_key.to_expanded_bytes().to_vec()),
                Some(ee_cert),
                seed,
                ct.as_slice().to_vec(),
                ss.as_slice().to_vec(),
            )
        }
        OtherMlKem768 => {
            let (ee_public_key, ee_secret_key, ee_cert, seed) =
                match generate_kem_cert!(signer, ta_cert, MlKem768::from_seed, OtherMlKem768) {
                    Ok((ee_public_key, ee_secret_key, ee_cert, seed)) => {
                        (ee_public_key, ee_secret_key, ee_cert, seed)
                    }
                    Err(e) => {
                        error!("Failed to generate KEM certificate: {e:?}");
                        return Err(e);
                    }
                };
            let (ct, ss) = ee_public_key.encapsulate();
            let ss2 = ee_secret_key.decapsulate(&ct);
            assert_eq!(ss, ss2);

            (
                // to_bytes() is the 64-byte seed in ml-kem 0.3; this slot is the expanded key
                #[allow(deprecated)]
                Some(ee_secret_key.to_expanded_bytes().to_vec()),
                Some(ee_cert),
                seed,
                ct.as_slice().to_vec(),
                ss.as_slice().to_vec(),
            )
        }
        OtherMlKem1024 => {
            let (ee_public_key, ee_secret_key, ee_cert, seed) =
                match generate_kem_cert!(signer, ta_cert, MlKem1024::from_seed, OtherMlKem1024) {
                    Ok((ee_public_key, ee_secret_key, ee_cert, seed)) => {
                        (ee_public_key, ee_secret_key, ee_cert, seed)
                    }
                    Err(e) => {
                        error!("Failed to generate KEM certificate: {e:?}");
                        return Err(e);
                    }
                };
            let (ct, ss) = ee_public_key.encapsulate();
            let ss2 = ee_secret_key.decapsulate(&ct);
            assert_eq!(ss, ss2);

            (
                // to_bytes() is the 64-byte seed in ml-kem 0.3; this slot is the expanded key
                #[allow(deprecated)]
                Some(ee_secret_key.to_expanded_bytes().to_vec()),
                Some(ee_cert),
                seed,
                ct.as_slice().to_vec(),
                ss.as_slice().to_vec(),
            )
        }
        KemAlgorithms::MlKem768Rsa2048Sha3_256 => {
            let (composite_sk, composite_pub_key, d, z) =
                generate_composite_rsa_key!(MlKem768::from_seed, 2048);
            let (ss, ct, _oid) = comp_encap_rsa!(
                composite_pub_key,
                1184,
                ID_MLKEM768_RSA2048_SHA3_256,
                MlKem768
            );
            let cert = generate_ml_kem_cert(
                &signer,
                &ta_cert,
                &composite_pub_key,
                KemAlgorithms::MlKem768Rsa2048Sha3_256,
            )?;
            (Some(composite_sk), Some(cert), get_seed(&d, &z), ct, ss)
        }
        KemAlgorithms::MlKem768Rsa3072Sha3_256 => {
            let (composite_sk, composite_pub_key, d, z) =
                generate_composite_rsa_key!(MlKem768::from_seed, 3072);
            let (ss, ct, _oid) = comp_encap_rsa!(
                composite_pub_key,
                1184,
                ID_MLKEM768_RSA3072_SHA3_256,
                MlKem768
            );
            let cert = generate_ml_kem_cert(
                &signer,
                &ta_cert,
                &composite_pub_key,
                KemAlgorithms::MlKem768Rsa3072Sha3_256,
            )?;
            (Some(composite_sk), Some(cert), get_seed(&d, &z), ct, ss)
        }
        KemAlgorithms::MlKem768Rsa4096Sha3_256 => {
            let (composite_sk, composite_pub_key, d, z) =
                generate_composite_rsa_key!(MlKem768::from_seed, 4096);
            let (ss, ct, _oid) = comp_encap_rsa!(
                composite_pub_key,
                1184,
                ID_MLKEM768_RSA4096_SHA3_256,
                MlKem768
            );
            let cert = generate_ml_kem_cert(
                &signer,
                &ta_cert,
                &composite_pub_key,
                KemAlgorithms::MlKem768Rsa4096Sha3_256,
            )?;
            (Some(composite_sk), Some(cert), get_seed(&d, &z), ct, ss)
        }
        KemAlgorithms::MlKem1024Rsa3072Sha3_256 => {
            let (composite_sk, composite_pub_key, d, z) =
                generate_composite_rsa_key!(MlKem1024::from_seed, 3072);
            let (ss, ct, _oid) = comp_encap_rsa!(
                composite_pub_key,
                1568,
                ID_MLKEM1024_RSA3072_SHA3_256,
                MlKem1024
            );
            let cert = generate_ml_kem_cert(
                &signer,
                &ta_cert,
                &composite_pub_key,
                KemAlgorithms::MlKem1024Rsa3072Sha3_256,
            )?;
            (Some(composite_sk), Some(cert), get_seed(&d, &z), ct, ss)
        }
        KemAlgorithms::MlKem768X25519Sha3_256 => {
            todo!("generate_kem_cert for EC variants")
        }
        KemAlgorithms::MlKem768EcdhP256Sha3_256 => {
            let (composite_sk, composite_pub_key, d, z) =
                generate_composite_ecdh_key!(MlKem768::from_seed, p256::NistP256);

            let (ss, ct, _oid) = comp_encap_ecdh!(
                composite_pub_key,
                1184,
                ID_MLKEM768_ECDH_P256_SHA3_256,
                MlKem768,
                p256::NistP256
            );
            let cert = generate_ml_kem_cert(
                &signer,
                &ta_cert,
                &composite_pub_key,
                KemAlgorithms::MlKem768EcdhP256Sha3_256,
            )?;
            (Some(composite_sk), Some(cert), get_seed(&d, &z), ct, ss)
        }
        KemAlgorithms::MlKem768EcdhP384Sha3_256 => {
            let (composite_sk, composite_pub_key, d, z) =
                generate_composite_ecdh_key!(MlKem768::from_seed, p384::NistP384);

            let (ss, ct, _oid) = comp_encap_ecdh!(
                composite_pub_key,
                1184,
                ID_MLKEM768_ECDH_P384_SHA3_256,
                MlKem768,
                p384::NistP384
            );
            let cert = generate_ml_kem_cert(
                &signer,
                &ta_cert,
                &composite_pub_key,
                KemAlgorithms::MlKem768EcdhP384Sha3_256,
            )?;
            (Some(composite_sk), Some(cert), get_seed(&d, &z), ct, ss)
        }
        KemAlgorithms::MlKem1024EcdhP384Sha3_256 => {
            let (composite_sk, composite_pub_key, d, z) =
                generate_composite_ecdh_key!(MlKem1024::from_seed, p384::NistP384);

            let (ss, ct, _oid) = comp_encap_ecdh!(
                composite_pub_key,
                1568,
                ID_MLKEM1024_ECDH_P384_SHA3_256,
                MlKem1024,
                p384::NistP384
            );
            let cert = generate_ml_kem_cert(
                &signer,
                &ta_cert,
                &composite_pub_key,
                KemAlgorithms::MlKem1024EcdhP384Sha3_256,
            )?;
            (Some(composite_sk), Some(cert), get_seed(&d, &z), ct, ss)
        }
        KemAlgorithms::MlKem1024X448Sha3_256 => {
            todo!("generate_kem_cert for EC variants")
        }
        KemAlgorithms::MlKem1024EcdhP521Sha3_256 => {
            let (composite_sk, composite_pub_key, d, z) =
                generate_composite_ecdh_key!(MlKem1024::from_seed, p521::NistP521);

            let (ss, ct, _oid) = comp_encap_ecdh!(
                composite_pub_key,
                1568,
                ID_MLKEM1024_ECDH_P521_SHA3_256,
                MlKem1024,
                p521::NistP521
            );
            let cert = generate_ml_kem_cert(
                &signer,
                &ta_cert,
                &composite_pub_key,
                KemAlgorithms::MlKem1024EcdhP521Sha3_256,
            )?;
            (Some(composite_sk), Some(cert), get_seed(&d, &z), ct, ss)
        }
    };

    let cert = match new_cert {
        Some(cert) => cert,
        None => {
            error!("Failed to generate new KEM cert");
            return Err(Error::Unrecognized);
        }
    };
    let private_key = match private_key_bytes {
        Some(private_key) => private_key,
        None => {
            error!("Failed to generate new KEM key");
            return Err(Error::Unrecognized);
        }
    };

    let mut ct_file =
        File::create(output_folder.join(format!("{}_ciphertext.bin", kem.filename())))?;
    let _ = ct_file.write_all(&ct);

    let mut ss_file = File::create(output_folder.join(format!("{}_ss.bin", kem.filename())))?;
    let _ = ss_file.write_all(&ss);

    let mut is_composite_kem = false;
    let private_key_bytes = match kem {
        KemAlgorithms::MlKem512 => {
            let pk = MlKem512PrivateKey::ExpandedKey(
                MlKem512Expanded::new(private_key.clone())
                    .map_err(|e| Error::MlKem(format!("{e:?}")))?,
            );
            pk.to_der()?
        }
        KemAlgorithms::MlKem768 => {
            let pk = MlKem768PrivateKey::ExpandedKey(
                MlKem768Expanded::new(private_key.clone())
                    .map_err(|e| Error::MlKem(format!("{e:?}")))?,
            );
            pk.to_der()?
        }
        KemAlgorithms::MlKem1024 => {
            let pk = MlKem1024PrivateKey::ExpandedKey(
                MlKem1024Expanded::new(private_key.clone())
                    .map_err(|e| Error::MlKem(format!("{e:?}")))?,
            );
            pk.to_der()?
        }
        KemAlgorithms::MlKem768Rsa2048Sha3_256 => {
            is_composite_kem = true;
            private_key.clone()
        }
        KemAlgorithms::MlKem768Rsa3072Sha3_256 => {
            is_composite_kem = true;
            private_key.clone()
        }
        KemAlgorithms::MlKem768Rsa4096Sha3_256 => {
            is_composite_kem = true;
            private_key.clone()
        }
        KemAlgorithms::MlKem1024Rsa3072Sha3_256 => {
            is_composite_kem = true;
            private_key.clone()
        }
        KemAlgorithms::MlKem768X25519Sha3_256 => {
            todo!("serialize expanded as private key")
        }
        KemAlgorithms::MlKem768EcdhP256Sha3_256 => {
            is_composite_kem = true;
            private_key.clone()
        }
        KemAlgorithms::MlKem768EcdhP384Sha3_256 => {
            is_composite_kem = true;
            private_key.clone()
        }
        KemAlgorithms::MlKem1024EcdhP384Sha3_256 => {
            is_composite_kem = true;
            private_key.clone()
        }
        KemAlgorithms::MlKem1024X448Sha3_256 => {
            is_composite_kem = true;
            private_key.clone()
        }
        KemAlgorithms::MlKem1024EcdhP521Sha3_256 => {
            is_composite_kem = true;
            private_key.clone()
        }
    };

    let mut ee_file = File::create(output_folder.join(format!("{}_ee.der", kem.filename())))?;
    let _ = ee_file.write_all(&cert.to_der()?);

    let der_oak = encode_kem_private_key(kem, &private_key_bytes)
        .expect("Failed to encode private key w/expanded key as OneAsymmetricKey");

    if !is_composite_kem {
        let mut ee_key_file =
            File::create(output_folder.join(format!("{}_expandedkey_priv.der", kem.filename())))?;
        let _ = ee_key_file.write_all(&der_oak);
        let private_key_bytes_seed = match kem {
            KemAlgorithms::MlKem512 => {
                let pk = MlKem512PrivateKey::Seed(
                    MlKemSeed::new(seed.clone()).map_err(|e| Error::MlKem(format!("{e:?}")))?,
                );
                pk.to_der()?
            }
            KemAlgorithms::MlKem768 => {
                let pk = MlKem768PrivateKey::Seed(
                    MlKemSeed::new(seed.clone()).map_err(|e| Error::MlKem(format!("{e:?}")))?,
                );
                pk.to_der()?
            }
            KemAlgorithms::MlKem1024 => {
                let pk = MlKem1024PrivateKey::Seed(
                    MlKemSeed::new(seed.clone()).map_err(|e| Error::MlKem(format!("{e:?}")))?,
                );
                pk.to_der()?
            }
            KemAlgorithms::MlKem768Rsa2048Sha3_256 => private_key.clone(),
            KemAlgorithms::MlKem768Rsa3072Sha3_256 => private_key.clone(),
            KemAlgorithms::MlKem768Rsa4096Sha3_256 => private_key.clone(),
            KemAlgorithms::MlKem1024Rsa3072Sha3_256 => private_key.clone(),
            KemAlgorithms::MlKem768X25519Sha3_256 => {
                todo!("serialize expanded as private key")
            }
            KemAlgorithms::MlKem768EcdhP256Sha3_256 => private_key.clone(),
            KemAlgorithms::MlKem768EcdhP384Sha3_256 => private_key.clone(),
            KemAlgorithms::MlKem1024EcdhP384Sha3_256 => private_key.clone(),
            KemAlgorithms::MlKem1024X448Sha3_256 => private_key.clone(),
            KemAlgorithms::MlKem1024EcdhP521Sha3_256 => private_key.clone(),
        };

        let der_oak_seed = encode_kem_private_key(kem, &private_key_bytes_seed)
            .expect("Failed to encode private key w/seed as OneAsymmetricKey");

        let mut ee_key_file =
            File::create(output_folder.join(format!("{}_seed_priv.der", kem.filename())))?;
        let _ = ee_key_file.write_all(&der_oak_seed);

        let private_key_bytes_both = match kem {
            KemAlgorithms::MlKem512 => {
                let pk = MlKem512Both {
                    seed: MlKemSeed::new(seed).map_err(|e| Error::MlKem(format!("{e:?}")))?,
                    expanded_key: MlKem512Expanded::new(private_key)
                        .map_err(|e| Error::MlKem(format!("{e:?}")))?,
                };
                pk.to_der()?
            }
            KemAlgorithms::MlKem768 => {
                let pk = MlKem768Both {
                    seed: MlKemSeed::new(seed).map_err(|e| Error::MlKem(format!("{e:?}")))?,
                    expanded_key: MlKem768Expanded::new(private_key)
                        .map_err(|e| Error::MlKem(format!("{e:?}")))?,
                };
                pk.to_der()?
            }
            KemAlgorithms::MlKem1024 => {
                let pk = MlKem1024Both {
                    seed: MlKemSeed::new(seed).map_err(|e| Error::MlKem(format!("{e:?}")))?,
                    expanded_key: MlKem1024Expanded::new(private_key)
                        .map_err(|e| Error::MlKem(format!("{e:?}")))?,
                };
                pk.to_der()?
            }
            KemAlgorithms::MlKem768Rsa2048Sha3_256 => private_key.clone(),
            KemAlgorithms::MlKem768Rsa3072Sha3_256 => private_key.clone(),
            KemAlgorithms::MlKem768Rsa4096Sha3_256 => private_key.clone(),
            KemAlgorithms::MlKem1024Rsa3072Sha3_256 => private_key.clone(),
            KemAlgorithms::MlKem768X25519Sha3_256 => {
                todo!("serialize expanded as private key")
            }
            KemAlgorithms::MlKem768EcdhP256Sha3_256 => private_key.clone(),
            KemAlgorithms::MlKem768EcdhP384Sha3_256 => private_key.clone(),
            KemAlgorithms::MlKem1024EcdhP384Sha3_256 => private_key.clone(),
            KemAlgorithms::MlKem1024X448Sha3_256 => private_key.clone(),
            KemAlgorithms::MlKem1024EcdhP521Sha3_256 => private_key.clone(),
        };

        let der_oak_both = encode_kem_private_key(kem, &private_key_bytes_both)
            .expect("Failed to encode private key w/both as OneAsymmetricKey");

        let mut ee_key_file =
            File::create(output_folder.join(format!("{}_both_priv.der", kem.filename())))?;
        let _ = ee_key_file.write_all(&der_oak_both);
    } else {
        let mut ee_key_file =
            File::create(output_folder.join(format!("{}_priv.der", kem.filename())))?;
        let _ = ee_key_file.write_all(&der_oak);
    }

    Ok(cert)
}

#[allow(dead_code)]
/// Generate a self-signed certificate for the given algorithm
pub fn generate_self_signed(
    sig: &SigAlgorithms,
    output_folder: &Path,
) -> crate::error::Result<Certificate> {
    let (signer, ta_cert) = match generate_ta(sig) {
        Ok((signer, ta_cert)) => (signer, ta_cert),
        Err(e) => {
            error!("Failed to generate TA cert: {e:?}");
            return Err(e);
        }
    };
    let mut ta_file = File::create(output_folder.join(format!("{sig}-ta.der")))?;
    let _ = ta_file.write_all(&signer.private_key());

    let mut ta_file = File::create(output_folder.join(format!("{sig}_ta.der")))?;
    let _ = ta_file.write_all(&ta_cert.to_der()?);
    Ok(ta_cert)
}
