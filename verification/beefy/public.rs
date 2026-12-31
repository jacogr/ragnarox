// Copyright (c) 2026 ragnarox contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Local test identities only. No secret input or production signing API.

use sha2::Sha256;
use std::io::{self, Read, Write};
use w3f_bls::{
    DoubleNuggetBLS, DoubleNuggetPublicKey, Keypair, Message, NuggetBLS, NuggetBLSnCPPoP,
    ProofOfPossessionGenerator, SecretKey, SerializableToBytes, TinyBLS381,
};

// Exercise a separate process with a fixed-width request and response.
fn main() -> io::Result<()> {
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    let mut request = [0; 43];
    // EOF between requests is clean. Truncation inside a request is an error.
    while input.read(&mut request[..1])? != 0 {
        input.read_exact(&mut request[1..])?;
        let index = u16::from_le_bytes([request[0], request[1]]);
        // Bound the public fixture namespace and require the protocol prefix.
        if index >= 1023 || &request[2..11] != b"jam_beefy" {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let seed = [b"ragnarox-public-beefy-test-".as_slice(), &request[..2]].concat();
        let secret = SecretKey::<TinyBLS381>::from_seed(&seed);
        let mut pair = Keypair {
            public: secret.to_public(),
            secret,
        };
        let key = pair.to_double_nugget_public_key().to_bytes();
        let msg = Message::new(b"jam_beefy", &request[11..]);
        let sig =
            NuggetBLS::<TinyBLS381, <TinyBLS381 as w3f_bls::EngineBLS>::SignatureGroup>::sign(
                &mut pair, &msg,
            )
            .to_bytes();
        let proof = ProofOfPossessionGenerator::<
            TinyBLS381,
            Sha256,
            DoubleNuggetPublicKey<TinyBLS381>,
            NuggetBLSnCPPoP<TinyBLS381>,
        >::generate_pok(&mut pair)
        .to_bytes();
        assert!(rx_bls::verify(&key, &request[2..], &sig));
        assert!(rx_bls::possession(&key, &proof));
        output.write_all(&key)?;
        output.write_all(&sig)?;
        output.write_all(&proof)?;
        output.flush()?;
    }
    Ok(())
}
