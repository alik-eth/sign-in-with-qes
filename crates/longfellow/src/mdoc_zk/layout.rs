use crate::{
    fields::{field2_128::Field2_128, fieldp256::FieldP256},
    mdoc_zk::CircuitVersion,
};
use anyhow::anyhow;
#[cfg(test)]
use educe::Educe;

/// Determines the layout of the signature circuit and hash circuit inputs for the mdoc_zk
/// system.
pub(crate) struct InputLayout {
    version: CircuitVersion,
    attributes: u8,
}

impl InputLayout {
    /// Constructs a layout object for the given circuit interface version and number of
    /// attributes to present.
    ///
    /// # Errors
    ///
    /// Returns an error if the number of attributes is not between one and four.
    pub(crate) fn new(version: CircuitVersion, attributes: u8) -> Result<Self, anyhow::Error> {
        if attributes == 0 || attributes > 4 {
            return Err(anyhow!("unsupported number of attributes: {attributes}"));
        }
        Ok(Self {
            version,
            attributes,
        })
    }

    /// Returns the length of the statement for the signature circuit, in P-256 field elements.
    ///
    /// This includes only public inputs, including the implicit 1.
    pub(crate) fn signature_statement_length(&self) -> usize {
        // Signature circuit input layout is unchanged between circuit versions 6 and 7.
        match self.version {
            CircuitVersion::V6 | CircuitVersion::V7 | CircuitVersion::V12 => {}
        }
        1 // implicit 1
            + 2 // issuer public key
            + 1 // hash of session transcript
            + 3 * 2 * 128 // MAC tags
            + 128 // MAC verifier key share
    }

    /// Returns the length of the input for the signature circuit, in P-256 field elements.
    ///
    /// This includes all public and private inputs, including the implicit 1.
    pub(crate) fn signature_input_length(&self) -> usize {
        // Signature circuit input layout is unchanged between circuit versions 6 and 7.
        match self.version {
            CircuitVersion::V6 | CircuitVersion::V7 | CircuitVersion::V12 => {}
        }
        self.signature_statement_length()
            + 1 // hash of credential
            + 2 // device public key
            + EcdsaWitness::LENGTH // signature verification witness, credential
            + EcdsaWitness::LENGTH // signature verification witness, device binding
            + 3 * (256 * 2 / 2) // MAC prover key shares and messages
    }

    /// Segments the signature circuit's public inputs by purpose.
    ///
    /// # Panics
    ///
    /// Panics if the input slice is not of the length given by [`Self::signature_statement_length()`].
    pub(crate) fn split_signature_statement<'a>(
        &self,
        input: &'a mut [FieldP256],
    ) -> SplitSignatureStatement<'a> {
        assert_eq!(input.len(), self.signature_statement_length());
        // After this assertion, all subsequent `unwrap()` and `split_at_mut()` calls should not panic.

        let (implicit_one, input) = input.split_first_mut().unwrap();
        let (issuer_public_key_x, input) = input.split_first_mut().unwrap();
        let (issuer_public_key_y, input) = input.split_first_mut().unwrap();
        let (e_session_transcript, input) = input.split_first_mut().unwrap();
        let (mac_tags, input) = input.split_at_mut(3 * 2 * 128);
        let (mac_verifier_key_share, input) = input.split_at_mut(128);
        assert!(input.is_empty());

        SplitSignatureStatement {
            implicit_one,
            issuer_public_key_x,
            issuer_public_key_y,
            e_session_transcript,
            mac_tags: mac_tags.try_into().unwrap(),
            mac_verifier_key_share: mac_verifier_key_share.try_into().unwrap(),
        }
    }

    /// Segments the signature circuit's inputs by purpose.
    ///
    /// # Panics
    ///
    /// Panics if the input slice is not of the length given by [`Self::signature_input_length()`].
    pub(crate) fn split_signature_input<'a>(
        &self,
        input: &'a mut [FieldP256],
    ) -> SplitSignatureInput<'a> {
        assert_eq!(input.len(), self.signature_input_length());
        // After this assertion, all subsequent `unwrap()` and `split_at_mut()` calls should not panic.

        let (statement, input) = input.split_at_mut(self.signature_statement_length());
        let statement = self.split_signature_statement(statement);
        let (e_credential, input) = input.split_first_mut().unwrap();
        let (device_public_key_x, input) = input.split_first_mut().unwrap();
        let (device_public_key_y, input) = input.split_first_mut().unwrap();
        let (credential_ecdsa_witness, input) = input.split_at_mut(EcdsaWitness::LENGTH);
        let (device_ecdsa_witness, input) = input.split_at_mut(EcdsaWitness::LENGTH);
        let (mac_witnesses, input) = input.split_at_mut(3 * 256 * 2 / 2);
        assert!(input.is_empty());

        SplitSignatureInput {
            statement,
            e_credential,
            device_public_key_x,
            device_public_key_y,
            credential_ecdsa_witness: EcdsaWitness::new(
                credential_ecdsa_witness.try_into().unwrap(),
            ),
            device_ecdsa_witness: EcdsaWitness::new(device_ecdsa_witness.try_into().unwrap()),
            mac_witnesses: mac_witnesses.try_into().unwrap(),
        }
    }

    /// Returns the length of the statement for the hash circuit, in GF(2^128) field elements.
    ///
    /// This includes only public inputs, including the implicit 1.
    pub(crate) fn hash_statement_length(&self) -> usize {
        let wires_per_attribute = match self.version {
            CircuitVersion::V6 => AttributeInputV6::LENGTH,
            CircuitVersion::V7 | CircuitVersion::V12 => AttributeInputV7::LENGTH,
        };
        1 // implicit 1
            + usize::from(self.attributes) * wires_per_attribute // attribute CBOR data
            + 20 * 8 // time in RFC 3339 format
            + self.v12_extra_hash_statement_wires() // v12 nullifier/escrow/enroll block
            + 3 * 2 // MAC tags
            + 1 // MAC verifier key share
    }

    /// Number of extra hash-circuit public-input wires the v12 mdoc
    /// circuit carries between the `time` block and the MAC region.
    ///
    /// Mirrors the `fill_attributes` ordering in
    /// `vendor/longfellow-zk/lib/circuits/mdoc/mdoc_zk.cc`: after the
    /// `now[20]` bit-string the v12 circuit emits
    ///   - `contract_hash`     8 bytes  -> 64 bits (`fill_bit_string`)
    ///   - `nullifier_target`  256 bits (`push_v256_hash`)
    ///   - `binding_target`    256 bits
    ///   - `escrow_target`     256 bits
    ///   - `enroll_commit`     256 bits
    ///   - `enroll_nullifier`  256 bits
    /// Total = 64 + 5 * 256 = 1344 wires. V6/V7 carry none of these.
    pub(crate) fn v12_extra_hash_statement_wires(&self) -> usize {
        match self.version {
            CircuitVersion::V6 | CircuitVersion::V7 => 0,
            CircuitVersion::V12 => {
                V12_CONTRACT_HASH_BITS + 5 * V12_HASH_TARGET_BITS
            }
        }
    }

    /// Returns the length of the input for the hash circuit, in GF(2^128) field elements.
    ///
    /// This includes all public and private inputs, including the implicit 1.
    pub(crate) fn hash_input_length(&self) -> usize {
        let sha_256_max_blocks = self.sha_256_max_blocks();
        let wires_per_attribute = match self.version {
            CircuitVersion::V6 => AttributeWitnessV6::LENGTH,
            CircuitVersion::V7 | CircuitVersion::V12 => AttributeWitnessV7::LENGTH,
        };
        self.hash_statement_length()
            + 256 // hash of credential
            + 2 * 256 // device public key
            + 8 // number of SHA-256 blocks
            + sha_256_input_wires(sha_256_max_blocks) // padded SHA-256 input for credential
            + sha_256_witness_wires(sha_256_max_blocks) // SHA-256 witness for credential
            + 12 // validFrom CBOR offset
            + 12 // validUntil CBOR offset
            + 12 // deviceKeyInfo CBOR offset
            + 12 // valueDigests CBOR offset
            + usize::from(self.attributes) * wires_per_attribute
            + 3 * 2 // MAC prover key shares
    }

    /// Returns the maximum number of SHA-256 blocks allowed for the credential hash.
    pub(crate) fn sha_256_max_blocks(&self) -> usize {
        match self.version {
            CircuitVersion::V6 => SHA_256_CREDENTIAL_MAX_BLOCKS_V6,
            CircuitVersion::V7 | CircuitVersion::V12 => SHA_256_CREDENTIAL_MAX_BLOCKS_V7,
        }
    }

    /// Segments the hash circuit's public inputs by purpose.
    ///
    /// # Panics
    ///
    /// Panics if the input slice is not of the length given by [`Self::hash_statement_length()`].
    pub(crate) fn split_hash_statement<'a>(
        &self,
        input: &'a mut [Field2_128],
    ) -> SplitHashStatement<'a> {
        assert_eq!(input.len(), self.hash_statement_length());
        // After this assertion, all subsequent `unwrap()` and `split_at_mut()` calls should not panic.

        // Re-assert the bounds on `attributes` that were previously checked in the constructor.
        assert!(self.attributes >= 1);
        assert!(self.attributes <= 4);

        let (implicit_one, mut input) = input.split_first_mut().unwrap();

        let attribute_inputs = match self.version {
            CircuitVersion::V6 => {
                let mut attribute_inputs = AttributeInputsV6::default();
                for out in attribute_inputs.inputs[0..self.attributes.into()].iter_mut() {
                    let (chunk, rest) = input.split_at_mut(AttributeInputV6::LENGTH);
                    input = rest;

                    let (cbor_data, cbor_length) =
                        chunk.split_at_mut(ATTRIBUTE_CBOR_DATA_LENGTH_V6 * 8);

                    *out = Some(AttributeInputV6 {
                        cbor_data: cbor_data.try_into().unwrap(),
                        cbor_length: cbor_length.try_into().unwrap(),
                    });
                }
                AttributeInputs::V6(attribute_inputs)
            }
            CircuitVersion::V7 | CircuitVersion::V12 => {
                let mut attribute_inputs = AttributeInputsV7::default();
                for out in attribute_inputs.inputs[0..self.attributes.into()].iter_mut() {
                    let (chunk, rest) = input.split_at_mut(AttributeInputV7::LENGTH);
                    input = rest;

                    let (cbor_identifier, chunk) =
                        chunk.split_at_mut(ATTRIBUTE_CBOR_IDENTIFIER_LENGTH_V7 * 8);
                    let (cbor_value, chunk) =
                        chunk.split_at_mut(ATTRIBUTE_CBOR_VALUE_LENGTH_V7 * 8);
                    let (id_length, value_length) = chunk.split_at_mut(8);

                    *out = Some(AttributeInputV7 {
                        cbor_identifier: cbor_identifier.try_into().unwrap(),
                        cbor_value: cbor_value.try_into().unwrap(),
                        id_length: id_length.try_into().unwrap(),
                        value_length: value_length.try_into().unwrap(),
                    });
                }
                AttributeInputs::V7(attribute_inputs)
            }
        };

        let (time, input) = input.split_at_mut(20 * 8);

        // v12 nullifier / escrow / enroll public-input block. Sits
        // between `time` and the MAC region (see `fill_attributes` in
        // `mdoc_zk.cc`). Empty for V6/V7.
        let (v12_public, input) =
            input.split_at_mut(self.v12_extra_hash_statement_wires());
        let v12_public = match self.version {
            CircuitVersion::V6 | CircuitVersion::V7 => None,
            CircuitVersion::V12 => {
                let (contract_hash, rest) =
                    v12_public.split_at_mut(V12_CONTRACT_HASH_BITS);
                let (nullifier, rest) = rest.split_at_mut(V12_HASH_TARGET_BITS);
                let (binding, rest) = rest.split_at_mut(V12_HASH_TARGET_BITS);
                let (escrow, rest) = rest.split_at_mut(V12_HASH_TARGET_BITS);
                let (enroll_commit, rest) =
                    rest.split_at_mut(V12_HASH_TARGET_BITS);
                let (enroll_nullifier, rest) =
                    rest.split_at_mut(V12_HASH_TARGET_BITS);
                assert!(rest.is_empty());
                Some(V12HashPublicInputs {
                    contract_hash: contract_hash.try_into().unwrap(),
                    nullifier: nullifier.try_into().unwrap(),
                    binding: binding.try_into().unwrap(),
                    escrow: escrow.try_into().unwrap(),
                    enroll_commit: enroll_commit.try_into().unwrap(),
                    enroll_nullifier: enroll_nullifier.try_into().unwrap(),
                })
            }
        };

        let (mac_tags, input) = input.split_at_mut(3 * 2);
        let (mac_verifier_key_share, input) = input.split_first_mut().unwrap();
        assert!(input.is_empty());

        SplitHashStatement {
            implicit_one,
            attribute_inputs,
            time: time.try_into().unwrap(),
            v12_public,
            mac_tags: mac_tags.try_into().unwrap(),
            mac_verifier_key_share,
        }
    }

    /// Segments the hash circuit's inputs by purpose.
    ///
    /// # Panics
    ///
    /// Panics if the input slice is not of the length given by [`Self::hash_input_length()`].
    pub(crate) fn split_hash_input<'a>(&self, input: &'a mut [Field2_128]) -> SplitHashInput<'a> {
        assert_eq!(input.len(), self.hash_input_length());
        // After this assertion, all subsequent `unwrap()` and `split_at_mut()` calls should not panic.

        // Re-assert the bounds on `attributes` that were previously checked in the constructor.
        assert!(self.attributes >= 1);
        assert!(self.attributes <= 4);

        let sha_256_max_blocks = self.sha_256_max_blocks();

        let (statement, input) = input.split_at_mut(self.hash_statement_length());
        let statement = self.split_hash_statement(statement);
        let (e_credential, input) = input.split_at_mut(256);
        let (device_public_key_x, input) = input.split_at_mut(256);
        let (device_public_key_y, input) = input.split_at_mut(256);
        let (sha_256_block_count, input) = input.split_at_mut(8);
        let (sha_256_input, input) = input.split_at_mut(sha_256_input_wires(sha_256_max_blocks));
        let (sha_256_witness_credential, input) =
            input.split_at_mut(sha_256_witness_wires(sha_256_max_blocks));
        let (valid_from_offset, input) = input.split_at_mut(CBOR_OFFSET_BITS);
        let (valid_until_offset, input) = input.split_at_mut(CBOR_OFFSET_BITS);
        let (device_key_info_offset, input) = input.split_at_mut(CBOR_OFFSET_BITS);
        let (value_digests_offset, mut input) = input.split_at_mut(CBOR_OFFSET_BITS);

        let attribute_witnesses = match self.version {
            CircuitVersion::V6 => {
                let mut attribute_witnesses = AttributeWitnessesV6::default();
                for out in attribute_witnesses.inputs[0..self.attributes.into()].iter_mut() {
                    let (chunk, rest) = input.split_at_mut(AttributeWitnessV6::LENGTH);
                    input = rest;

                    let (sha_256_input, chunk) = chunk.split_at_mut(2 * 64 * 8);
                    let (sha_256_witness, chunk) =
                        chunk.split_at_mut(2 * Sha256BlockWitness::LENGTH);
                    let (digest_offset, chunk) = chunk.split_at_mut(CBOR_OFFSET_BITS);
                    let (cbor_data_offset, chunk) = chunk.split_at_mut(CBOR_OFFSET_BITS);
                    let (cbor_data_length, chunk) = chunk.split_at_mut(CBOR_OFFSET_BITS);
                    let (unused_offset, chunk) = chunk.split_at_mut(CBOR_OFFSET_BITS);
                    let (unused_length, chunk) = chunk.split_at_mut(CBOR_OFFSET_BITS);
                    assert!(chunk.is_empty());

                    *out = Some(AttributeWitnessV6 {
                        sha_256_input: sha_256_input.try_into().unwrap(),
                        sha_256_witness: Sha256Witness {
                            input: sha_256_witness,
                        },
                        digest_offset: digest_offset.try_into().unwrap(),
                        cbor_data_offset: cbor_data_offset.try_into().unwrap(),
                        cbor_data_length: cbor_data_length.try_into().unwrap(),
                        unused_offset: unused_offset.try_into().unwrap(),
                        unused_length: unused_length.try_into().unwrap(),
                    });
                }
                AttributeWitnesses::V6(attribute_witnesses)
            }
            // V12 reuses the v7 per-attribute witness shape; the v12
            // delta is entirely in the public-input (statement) region.
            CircuitVersion::V7 | CircuitVersion::V12 => {
                let mut attribute_witnesses = AttributeWitnessesV7::default();
                for out in attribute_witnesses.inputs[0..self.attributes.into()].iter_mut() {
                    let (chunk, rest) = input.split_at_mut(AttributeWitnessV7::LENGTH);
                    input = rest;

                    let (sha_256_input, chunk) = chunk.split_at_mut(2 * 64 * 8);
                    let (sha_256_witness, chunk) =
                        chunk.split_at_mut(2 * Sha256BlockWitness::LENGTH);
                    let (digest_offset, chunk) = chunk.split_at_mut(CBOR_OFFSET_BITS);
                    let (cbor_data_offset, chunk) = chunk.split_at_mut(CBOR_OFFSET_BITS);
                    let (cbor_data_length, chunk) = chunk.split_at_mut(CBOR_OFFSET_BITS);
                    let (unused_offset, chunk) = chunk.split_at_mut(CBOR_OFFSET_BITS);
                    let (unused_length, chunk) = chunk.split_at_mut(CBOR_OFFSET_BITS);

                    let (kv_offset_1, chunk) = chunk.split_at_mut(CBOR_OFFSET_BITS);
                    let (kv_offset_2, chunk) = chunk.split_at_mut(CBOR_OFFSET_BITS);
                    let (kv_offset_3, chunk) = chunk.split_at_mut(CBOR_OFFSET_BITS);
                    let (kv_length_0, chunk) = chunk.split_at_mut(CBOR_OFFSET_BITS);
                    let (kv_length_1, chunk) = chunk.split_at_mut(CBOR_OFFSET_BITS);
                    let (kv_length_2, chunk) = chunk.split_at_mut(CBOR_OFFSET_BITS);
                    let (kv_length_3, chunk) = chunk.split_at_mut(CBOR_OFFSET_BITS);
                    let (kv_order_digest_id, chunk) = chunk.split_at_mut(2);
                    let (kv_order_random, chunk) = chunk.split_at_mut(2);
                    let (kv_order_element_identifier, chunk) = chunk.split_at_mut(2);
                    let (kv_order_element_value, chunk) = chunk.split_at_mut(2);

                    assert!(chunk.is_empty());

                    *out = Some(AttributeWitnessV7 {
                        inner: AttributeWitnessV6 {
                            sha_256_input: sha_256_input.try_into().unwrap(),
                            sha_256_witness: Sha256Witness {
                                input: sha_256_witness,
                            },
                            digest_offset: digest_offset.try_into().unwrap(),
                            cbor_data_offset: cbor_data_offset.try_into().unwrap(),
                            cbor_data_length: cbor_data_length.try_into().unwrap(),
                            unused_offset: unused_offset.try_into().unwrap(),
                            unused_length: unused_length.try_into().unwrap(),
                        },
                        kv_offset_1: kv_offset_1.try_into().unwrap(),
                        kv_offset_2: kv_offset_2.try_into().unwrap(),
                        kv_offset_3: kv_offset_3.try_into().unwrap(),
                        kv_lengths: [
                            kv_length_0.try_into().unwrap(),
                            kv_length_1.try_into().unwrap(),
                            kv_length_2.try_into().unwrap(),
                            kv_length_3.try_into().unwrap(),
                        ],
                        kv_order_digest_id: kv_order_digest_id.try_into().unwrap(),
                        kv_order_random: kv_order_random.try_into().unwrap(),
                        kv_order_element_identifier: kv_order_element_identifier
                            .try_into()
                            .unwrap(),
                        kv_order_element_value: kv_order_element_value.try_into().unwrap(),
                    });
                }
                AttributeWitnesses::V7(attribute_witnesses)
            }
        };

        let (mac_prover_key_shares, input) = input.split_at_mut(3 * 2);
        assert!(input.is_empty());

        SplitHashInput {
            statement,
            e_credential: e_credential.try_into().unwrap(),
            device_public_key_x: device_public_key_x.try_into().unwrap(),
            device_public_key_y: device_public_key_y.try_into().unwrap(),
            sha_256_block_count: sha_256_block_count.try_into().unwrap(),
            sha_256_input,
            sha_256_witness_credential: Sha256Witness {
                input: sha_256_witness_credential,
            },
            valid_from_offset: valid_from_offset.try_into().unwrap(),
            valid_until_offset: valid_until_offset.try_into().unwrap(),
            device_key_info_offset: device_key_info_offset.try_into().unwrap(),
            value_digests_offset: value_digests_offset.try_into().unwrap(),
            attribute_witnesses,
            mac_prover_key_shares: mac_prover_key_shares.try_into().unwrap(),
        }
    }
}

/// Pointers to different parts of the signature circuit's public inputs.
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(crate) struct SplitSignatureStatement<'a> {
    pub(crate) implicit_one: &'a mut FieldP256,
    pub(crate) issuer_public_key_x: &'a mut FieldP256,
    pub(crate) issuer_public_key_y: &'a mut FieldP256,
    pub(crate) e_session_transcript: &'a mut FieldP256,
    pub(crate) mac_tags: &'a mut [FieldP256; 3 * 2 * 128],
    pub(crate) mac_verifier_key_share: &'a mut [FieldP256; 128],
}

/// Pointers to different parts of the signature circuit's inputs.
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(crate) struct SplitSignatureInput<'a> {
    pub(crate) statement: SplitSignatureStatement<'a>,
    pub(crate) e_credential: &'a mut FieldP256,
    pub(crate) device_public_key_x: &'a mut FieldP256,
    pub(crate) device_public_key_y: &'a mut FieldP256,
    pub(crate) credential_ecdsa_witness: EcdsaWitness<'a>,
    pub(crate) device_ecdsa_witness: EcdsaWitness<'a>,
    pub(crate) mac_witnesses: &'a mut [FieldP256; 3 * 256 * 2 / 2],
}

/// Witnesses for ECDSA verification.
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(crate) struct EcdsaWitness<'a> {
    pub(crate) r_x: &'a mut FieldP256,
    pub(crate) r_y: &'a mut FieldP256,
    pub(crate) r_x_inverse: &'a mut FieldP256,
    pub(crate) neg_s_inverse: &'a mut FieldP256,
    pub(crate) q_x_inverse: &'a mut FieldP256,
    pub(crate) sum_g_q: &'a mut [FieldP256; 2],
    pub(crate) sum_g_r: &'a mut [FieldP256; 2],
    pub(crate) sum_q_r: &'a mut [FieldP256; 2],
    pub(crate) sum_g_q_r: &'a mut [FieldP256; 2],
    msm_witnesses: &'a mut [FieldP256; 256 + 255 * 3],
}

impl<'a> EcdsaWitness<'a> {
    /// Number of signature circuit input wires needed for ECDSA signature verification witnesses.
    pub(crate) const LENGTH: usize = {
        5 // r_x, r_y, r_x inverse, s inverse, Q_x inverse
            + 8 // precomputed curve point sums for MSM lookup table
            + 256 + 255 * 3 // MSM intermediate values
    };

    pub(crate) fn new(witnesses: &'a mut [FieldP256; EcdsaWitness::LENGTH]) -> Self {
        // Unwrap safety: these calls will not panic because the input array length is statically
        // known, and we don't index past the end of it.

        let (r_x, witnesses) = witnesses.split_first_mut().unwrap();
        let (r_y, witnesses) = witnesses.split_first_mut().unwrap();
        let (r_x_inverse, witnesses) = witnesses.split_first_mut().unwrap();
        let (neg_s_inverse, witnesses) = witnesses.split_first_mut().unwrap();
        let (q_x_inverse, witnesses) = witnesses.split_first_mut().unwrap();

        let (sum_g_q, witnesses) = witnesses.split_at_mut(2);
        let (sum_g_r, witnesses) = witnesses.split_at_mut(2);
        let (sum_q_r, witnesses) = witnesses.split_at_mut(2);
        let (sum_g_q_r, witnesses) = witnesses.split_at_mut(2);

        Self {
            r_x,
            r_y,
            r_x_inverse,
            neg_s_inverse,
            q_x_inverse,
            sum_g_q: sum_g_q.try_into().unwrap(),
            sum_g_r: sum_g_r.try_into().unwrap(),
            sum_q_r: sum_q_r.try_into().unwrap(),
            sum_g_q_r: sum_g_q_r.try_into().unwrap(),
            msm_witnesses: witnesses.try_into().unwrap(),
        }
    }

    /// Returns an iterator over witness values for each step of the multiscalar multiplication.
    ///
    /// Yields a tuple of the table index, and optionally the three projective coordinates of the
    /// accumulator point. The latter is not present on the last iteration.
    pub(crate) fn iter_msm(
        &'a mut self,
    ) -> impl Iterator<Item = (&'a mut FieldP256, Option<&'a mut [FieldP256; 3]>)> {
        self.msm_witnesses.chunks_mut(4).map(|chunk| {
            // Unwrap safety: chunks yielded by `chunks_mut()` are always nonempty.
            let (table_index, coordinates) = chunk.split_first_mut().unwrap();
            if coordinates.is_empty() {
                (table_index, None)
            } else {
                // Unwrap safety: the array length has remainder 1 mod 4, so this branch is only
                // taken when `chunk` has length 4, and `coordinates` has length 3.
                (
                    table_index,
                    Some(<&'a mut [FieldP256; 3]>::try_from(coordinates).unwrap()),
                )
            }
        })
    }
}

/// Pointers to different parts of the hash circuit's public inputs.
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(crate) struct SplitHashStatement<'a> {
    pub(crate) implicit_one: &'a mut Field2_128,
    pub(crate) attribute_inputs: AttributeInputs<'a>,
    pub(crate) time: &'a mut [Field2_128; 20 * 8],
    /// v12 nullifier / escrow / enroll public-input block. `Some` only
    /// for [`CircuitVersion::V12`]; `None` for V6/V7.
    pub(crate) v12_public: Option<V12HashPublicInputs<'a>>,
    pub(crate) mac_tags: &'a mut [Field2_128; 6],
    pub(crate) mac_verifier_key_share: &'a mut Field2_128,
}

/// The six v12-mdoc hash-circuit public-input groups, as bit-strings of
/// `Field2_128` 0/1 values.
///
/// Ordering and widths mirror `fill_attributes` in
/// `vendor/longfellow-zk/lib/circuits/mdoc/mdoc_zk.cc`: `contract_hash`
/// is an 8-byte big-endian bit-string (`fill_bit_string`), the five
/// 256-bit targets are `push_v256_hash` outputs.
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(crate) struct V12HashPublicInputs<'a> {
    /// 8-byte nullifier-domain contract hash, as 64 bits.
    pub(crate) contract_hash: &'a mut [Field2_128; V12_CONTRACT_HASH_BITS],
    /// `SHA-256(0x01 || holder_seed || context)` nullifier, 256 bits.
    pub(crate) nullifier: &'a mut [Field2_128; V12_HASH_TARGET_BITS],
    /// Holder-binding target hash, 256 bits.
    pub(crate) binding: &'a mut [Field2_128; V12_HASH_TARGET_BITS],
    /// Identity-escrow digest target, 256 bits.
    pub(crate) escrow: &'a mut [Field2_128; V12_HASH_TARGET_BITS],
    /// `SHA-256(0x03 || holder_seed)` enroll-commit, 256 bits.
    pub(crate) enroll_commit: &'a mut [Field2_128; V12_HASH_TARGET_BITS],
    /// `SHA-256(0x02 || e || ENROLL_DOMAIN_SEP)` enroll-nullifier, 256 bits.
    pub(crate) enroll_nullifier: &'a mut [Field2_128; V12_HASH_TARGET_BITS],
}

/// Bit-width of the v12 `contract_hash` public input (8 bytes).
pub(crate) const V12_CONTRACT_HASH_BITS: usize = 8 * 8;

/// Bit-width of each v12 256-bit hash-target public input.
pub(crate) const V12_HASH_TARGET_BITS: usize = 256;

/// Pointers to different parts of the hash circuit's inputs.
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(crate) struct SplitHashInput<'a> {
    pub(crate) statement: SplitHashStatement<'a>,
    pub(crate) e_credential: &'a mut [Field2_128; 256],
    pub(crate) device_public_key_x: &'a mut [Field2_128; 256],
    pub(crate) device_public_key_y: &'a mut [Field2_128; 256],
    pub(crate) sha_256_block_count: &'a mut [Field2_128; 8],
    pub(crate) sha_256_input: &'a mut [Field2_128],
    pub(crate) sha_256_witness_credential: Sha256Witness<'a>,
    pub(crate) valid_from_offset: &'a mut [Field2_128; CBOR_OFFSET_BITS],
    pub(crate) valid_until_offset: &'a mut [Field2_128; CBOR_OFFSET_BITS],
    pub(crate) device_key_info_offset: &'a mut [Field2_128; CBOR_OFFSET_BITS],
    pub(crate) value_digests_offset: &'a mut [Field2_128; CBOR_OFFSET_BITS],
    pub(crate) attribute_witnesses: AttributeWitnesses<'a>,
    pub(crate) mac_prover_key_shares: &'a mut [Field2_128; 3 * 2],
}

#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(crate) enum AttributeInputs<'a> {
    V6(AttributeInputsV6<'a>),
    V7(AttributeInputsV7<'a>),
}

#[derive(Default)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(crate) struct AttributeInputsV6<'a> {
    pub(crate) inputs: [Option<AttributeInputV6<'a>>; 4],
}

#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(crate) struct AttributeInputV6<'a> {
    pub(crate) cbor_data: &'a mut [Field2_128; ATTRIBUTE_CBOR_DATA_LENGTH_V6 * 8],
    pub(crate) cbor_length: &'a mut [Field2_128; 8],
}

impl<'a> AttributeInputV6<'a> {
    const LENGTH: usize = {
        ATTRIBUTE_CBOR_DATA_LENGTH_V6 * 8 // attribute identifier and value CBOR data
            + 8 // length of CBOR data
    };
}

#[derive(Default)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(crate) struct AttributeInputsV7<'a> {
    pub(crate) inputs: [Option<AttributeInputV7<'a>>; 4],
}

#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(crate) struct AttributeInputV7<'a> {
    pub(crate) cbor_identifier: &'a mut [Field2_128; ATTRIBUTE_CBOR_IDENTIFIER_LENGTH_V7 * 8],
    pub(crate) cbor_value: &'a mut [Field2_128; ATTRIBUTE_CBOR_VALUE_LENGTH_V7 * 8],
    pub(crate) id_length: &'a mut [Field2_128; 8],
    pub(crate) value_length: &'a mut [Field2_128; 8],
}

impl<'a> AttributeInputV7<'a> {
    const LENGTH: usize = {
        ATTRIBUTE_CBOR_IDENTIFIER_LENGTH_V7 * 8 // CBOR-encoded identifier
            + ATTRIBUTE_CBOR_VALUE_LENGTH_V7 * 8 // CBOR-encoded value
            + 8 // length of attribute identifier
            + 8 // length of attribute value
    };
}

#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(crate) struct Sha256Witness<'a> {
    input: &'a mut [Field2_128],
}

impl<'a> Sha256Witness<'a> {
    pub(crate) fn iter_blocks(&'a mut self) -> impl Iterator<Item = Sha256BlockWitness<'a>> {
        self.input
            .chunks_exact_mut(Sha256BlockWitness::LENGTH)
            .map(|input| {
                let (message_schedule, input) = input.split_at_mut(48 * 32 / 4);
                let (state_e_a, input) = input.split_at_mut(64 * 2 * 32 / 4);
                let (intermediate_hash_value, input) = input.split_at_mut(8 * 32 / 4);
                assert!(input.is_empty());

                Sha256BlockWitness {
                    message_schedule: message_schedule.try_into().unwrap(),
                    state_e_a: state_e_a.try_into().unwrap(),
                    intermediate_hash_value: intermediate_hash_value.try_into().unwrap(),
                }
            })
    }
}

#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(crate) struct Sha256BlockWitness<'a> {
    pub(crate) message_schedule: &'a mut [Field2_128; 48 * 32 / 4],
    pub(crate) state_e_a: &'a mut [Field2_128; 64 * 2 * 32 / 4],
    pub(crate) intermediate_hash_value: &'a mut [Field2_128; 8 * 32 / 4],
}

impl<'a> Sha256BlockWitness<'a> {
    /// Number of hash circuit input wires needed for SHA-256 verification witnesses per block.
    pub(crate) const LENGTH: usize = {
        48 * 32 / 4 // remainder of message schedule
        + 64 * 2 * 32 / 4 // state values e and a
        + 8 * 32 / 4 // intermediate hash value
    };
}

#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
#[allow(clippy::large_enum_variant)]
pub(crate) enum AttributeWitnesses<'a> {
    V6(AttributeWitnessesV6<'a>),
    V7(AttributeWitnessesV7<'a>),
}

#[derive(Default)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(crate) struct AttributeWitnessesV6<'a> {
    pub(crate) inputs: [Option<AttributeWitnessV6<'a>>; 4],
}

#[cfg_attr(test, derive(Debug, Educe))]
#[cfg_attr(test, educe(PartialEq))]
pub(crate) struct AttributeWitnessV6<'a> {
    pub(crate) sha_256_input: &'a mut [Field2_128; 2 * 64 * 8],
    pub(crate) sha_256_witness: Sha256Witness<'a>,
    pub(crate) digest_offset: &'a mut [Field2_128; CBOR_OFFSET_BITS],
    pub(crate) cbor_data_offset: &'a mut [Field2_128; CBOR_OFFSET_BITS],
    #[cfg_attr(test, educe(PartialEq(ignore)))]
    pub(crate) cbor_data_length: &'a mut [Field2_128; CBOR_OFFSET_BITS],
    #[cfg_attr(test, educe(PartialEq(ignore)))]
    pub(crate) unused_offset: &'a mut [Field2_128; CBOR_OFFSET_BITS],
    #[cfg_attr(test, educe(PartialEq(ignore)))]
    pub(crate) unused_length: &'a mut [Field2_128; CBOR_OFFSET_BITS],
}

impl<'a> AttributeWitnessV6<'a> {
    const LENGTH: usize = {
        2 * 64 * 8 // padded SHA-256 input for attribute
            + 2 * Sha256BlockWitness::LENGTH // SHA-256 witness for attribute
            + CBOR_OFFSET_BITS // digest CBOR offset
            + CBOR_OFFSET_BITS + CBOR_OFFSET_BITS // offset and length in SHA-256 preimage
            + CBOR_OFFSET_BITS + CBOR_OFFSET_BITS // unused offset and length
    };
}

// `educe` derives `PartialEq` (ignoring the non-comparable witness-pointer
// fields) but cannot derive the `Eq` marker. The resulting `PartialEq` is
// still a genuine equivalence relation, so the marker is sound to supply by
// hand — this lets the standard `#[derive(Eq)]` on the enclosing witness
// types resolve.
#[cfg(test)]
impl Eq for AttributeWitnessV6<'_> {}

#[cfg(test)]
impl Eq for AttributeWitnessV7<'_> {}

#[derive(Default)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(crate) struct AttributeWitnessesV7<'a> {
    pub(crate) inputs: [Option<AttributeWitnessV7<'a>>; 4],
}

#[cfg_attr(test, derive(Debug, Educe))]
#[cfg_attr(test, educe(PartialEq))]
pub(crate) struct AttributeWitnessV7<'a> {
    pub(crate) inner: AttributeWitnessV6<'a>,
    pub(crate) kv_offset_1: &'a mut [Field2_128; CBOR_OFFSET_BITS],
    pub(crate) kv_offset_2: &'a mut [Field2_128; CBOR_OFFSET_BITS],
    pub(crate) kv_offset_3: &'a mut [Field2_128; CBOR_OFFSET_BITS],
    pub(crate) kv_lengths: [&'a mut [Field2_128; CBOR_OFFSET_BITS]; 4],
    pub(crate) kv_order_digest_id: &'a mut [Field2_128; 2],
    pub(crate) kv_order_random: &'a mut [Field2_128; 2],
    pub(crate) kv_order_element_identifier: &'a mut [Field2_128; 2],
    pub(crate) kv_order_element_value: &'a mut [Field2_128; 2],
}

impl<'a> AttributeWitnessV7<'a> {
    const LENGTH: usize = {
        AttributeWitnessV6::LENGTH
            + 3 * CBOR_OFFSET_BITS // key-value pair offsets
            + 4 * CBOR_OFFSET_BITS // key-value pair lengths
            + 4 * 2 // permutation of key-value pairs
    };
}

/// Computes the number of input wires needed for the credential SHA-256 input, given the maximum
/// number of blocks.
///
/// Note that 18 bytes are subtracted from the actual length of the padded SHA-256 input, because
/// they are a constant prefix, and do not need to be provided.
fn sha_256_input_wires(max_blocks: usize) -> usize {
    (max_blocks * 64 - SHA_256_CREDENTIAL_KNOWN_PREFIX_BYTES) * 8
}

/// Number of wires for all block witnesses related to the credential SHA-256 calculation.
///
/// Takes the maximum number of SHA-256 blocks as an argument.
pub(crate) fn sha_256_witness_wires(max_blocks: usize) -> usize {
    max_blocks * Sha256BlockWitness::LENGTH
}

/// Maximum allowed number of SHA-256 blocks during verification of the issuer's signature over the
/// credential. (circuit version 6)
pub(crate) const SHA_256_CREDENTIAL_MAX_BLOCKS_V6: usize = 35;
/// Maximum allowed number of SHA-256 blocks during verification of the issuer's signature over the
/// credential. (circuit version 7)
pub(crate) const SHA_256_CREDENTIAL_MAX_BLOCKS_V7: usize = 40;

/// Length of the constant prefix excluded from the SHA-256 padded input witness.
///
/// This includes the first few fields of the encoded `Sig_structure` CBOR structure.
pub(crate) const SHA_256_CREDENTIAL_KNOWN_PREFIX_BYTES: usize = 18;

/// Number of bits and wires for each CBOR offset.
const CBOR_OFFSET_BITS: usize = 12;
/// Number of bytes allocated for attribute identifier and value.
pub(crate) const ATTRIBUTE_CBOR_DATA_LENGTH_V6: usize = 96;
/// Number of bytes allocated for attribute identifier.
pub(crate) const ATTRIBUTE_CBOR_IDENTIFIER_LENGTH_V7: usize = 32;
/// Number of bytes allocated for attribute value.
pub(crate) const ATTRIBUTE_CBOR_VALUE_LENGTH_V7: usize = 64;

#[cfg(test)]
mod tests {
    use crate::mdoc_zk::{CircuitVersion, layout::InputLayout, tests::load_circuits};
    use wasm_bindgen_test::wasm_bindgen_test;

    fn correct_lengths(version: CircuitVersion, attributes: u8) {
        let (sig_circuit, hash_circuit) = load_circuits(version, attributes);
        let layout = InputLayout::new(version, attributes).unwrap();
        assert_eq!(
            layout.signature_input_length(),
            sig_circuit.num_inputs(),
            "signature, {version:?}, {attributes} attributes"
        );
        assert_eq!(
            layout.hash_input_length(),
            hash_circuit.num_inputs(),
            "hash, {version:?}, {attributes} attributes"
        );
    }

    #[wasm_bindgen_test(unsupported = test)]
    fn correct_lengths_v6_1() {
        correct_lengths(CircuitVersion::V6, 1);
    }

    #[wasm_bindgen_test(unsupported = test)]
    fn correct_lengths_v6_2() {
        correct_lengths(CircuitVersion::V6, 2);
    }

    #[wasm_bindgen_test(unsupported = test)]
    fn correct_lengths_v6_3() {
        correct_lengths(CircuitVersion::V6, 3);
    }

    #[wasm_bindgen_test(unsupported = test)]
    fn correct_lengths_v6_4() {
        correct_lengths(CircuitVersion::V6, 4);
    }

    #[wasm_bindgen_test(unsupported = test)]
    fn correct_lengths_v7_1() {
        correct_lengths(CircuitVersion::V7, 1);
    }

    #[wasm_bindgen_test(unsupported = test)]
    fn correct_lengths_v7_2() {
        correct_lengths(CircuitVersion::V7, 2);
    }

    #[wasm_bindgen_test(unsupported = test)]
    fn correct_lengths_v7_3() {
        correct_lengths(CircuitVersion::V7, 3);
    }

    #[wasm_bindgen_test(unsupported = test)]
    fn correct_lengths_v7_4() {
        correct_lengths(CircuitVersion::V7, 4);
    }
}
