# Bounty3 Challenge Analysis

## Challenge Overview

The bounty3 challenge requires decrypting `seed.ct` which contains a 12-word BIP39 mnemonic phrase and a number in the format:
```
mnemonic: WORD1 WORD2 ... WORD12, number: NNNN
```

The prize is 60k OCT + 15k USD for successfully decrypting the ciphertext.

## Encryption Structure

### Ciphertext Format
- **9 ciphertexts total**: ct[0] = message length, ct[1-8] = content blocks
- **15 bytes per block**: Message divided into 15-byte chunks
- **Expected message length**: 106-120 bytes (8 content blocks)

### Encryption Parameters (from params.json)
- B = 337 (prime, determines g^k table size)
- noise_entropy_bits = 120
- depth_slope_bits = 16
- tuple2_fraction = 0.55 (N2 pairs vs N3 triplets)
- lpn_t = 16384, lpn_n = 4096

### Layer Structure
- Base layers with seeds (ztag, nonce)
- Each layer has independent R value derived from prf_R
- Edges have: layer_id, idx, sign (ch), weight (w), sigma (s)

## Key Equations

The fundamental encryption equation is:
```
S = R * P
```
Where:
- S = weighted sum = sum(± w * g[idx]) over all edges
- R = layer random value from prf_R
- P = plaintext field element (packed from 15 bytes)

For individual edges:
```
w = coef * R
```
Where coef is random for noise edges and constrained for signature edges.

## Attack Analysis

### Known Information
- First 10 characters are known: "mnemonic: "
- BIP39 wordlist has 2048 words
- Word 12 is constrained by checksum (4 bits)

### Attempted Approaches

1. **BIP39 Word Enumeration** (bounty3_bip39_attack.cpp)
   - Try all 2048 words for first position
   - Compute R = S / P for each guess
   - Challenge: Cannot verify correct R without additional constraints

2. **Edge Structure Analysis** (bounty3_edge_analysis.cpp)
   - Search for zero-sum pairs/triplets (delta = 0)
   - Search for weight ratios equal to g^k
   - Search for weights in g^B subgroup
   - Result: No special patterns found

3. **N2/N3 Pair Analysis** (bounty3_n2_check.cpp)
   - Identify potential N2 pairs by opposite signs
   - Check for zero-delta cases
   - Result: No exploitable relationships found

4. **Cross-block Analysis** (bounty3_comprehensive_attack.cpp)
   - Test common mnemonics and patterns
   - Compare R values across blocks
   - Result: R values are independent (different layer seeds)

### Key Observations

1. **No obvious vulnerabilities**: Edge weights appear random, no special patterns
2. **Independent R values**: Each ciphertext has its own layer seed, so R values can't be cross-verified
3. **Sigma values**: Computed from H matrix with random salt, cannot be used for verification
4. **tuple2_fraction interpretation**: May affect N2 vs N3 edge distribution

## Files Created

- `tests/bounty3_bip39_attack.cpp` - BIP39 word enumeration attack
- `tests/bounty3_comprehensive_attack.cpp` - Pattern-based mnemonic testing
- `tests/bounty3_deep_analysis.cpp` - Detailed ciphertext structure analysis
- `tests/bounty3_edge_analysis.cpp` - Edge relationship search
- `tests/bounty3_test_mnemonics.cpp` - Known mnemonic testing

## Open Questions

1. What does "extract R from the equation" specifically mean?
2. Is there a vulnerability in the prf_R construction for these parameters?
3. Is the mnemonic a well-known phrase or pattern-based?
4. Could the "number" field provide additional constraints?

## Potential Next Steps

1. Deeper analysis of LPN/Toeplitz construction in prf_R
2. Analysis of noise delta generation for potential biases
3. External verification using Octra wallet address derivation
4. Social engineering (checking if the mnemonic has special meaning)

## References

- bounty3_data/README.md - Challenge description
- include/pvac/ops/encrypt.hpp - Encryption implementation
- include/pvac/crypto/lpn.hpp - PRF construction
- tests/bounty_r2_attack.cpp - Previous R^2 attack (patched)
