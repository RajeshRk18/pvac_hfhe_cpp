// Deep analysis of bounty3 ciphertext structure to find R extraction vulnerability
#include <pvac/pvac.hpp>
#include <pvac/utils/text.hpp>

#include <cstdint>
#include <string>
#include <vector>
#include <iostream>
#include <fstream>
#include <iomanip>
#include <map>
#include <set>
#include <algorithm>
#include <cmath>

using namespace pvac;

namespace Magic {
    constexpr uint32_t CT  = 0x66699666;
    constexpr uint32_t PK  = 0x06660666;
    constexpr uint32_t VER = 1;
}

namespace io {
    uint32_t get32(std::istream& i) {
        uint32_t x = 0;
        i.read(reinterpret_cast<char*>(&x), 4);
        return x;
    }
    uint64_t get64(std::istream& i) {
        uint64_t x = 0;
        i.read(reinterpret_cast<char*>(&x), 8);
        return x;
    }
    BitVec getBv(std::istream& i) {
        auto b = BitVec::make((int)get32(i));
        for (size_t j = 0; j < (b.nbits + 63) / 64; ++j) b.w[j] = get64(i);
        return b;
    }
    Fp getFp(std::istream& i) {
        return { get64(i), get64(i) };
    }
}

namespace ser {
    using namespace io;
    Layer getLayer(std::istream& i) {
        Layer L{};
        L.rule = (RRule)i.get();
        if (L.rule == RRule::BASE) {
            L.seed.ztag = get64(i);
            L.seed.nonce.lo = get64(i);
            L.seed.nonce.hi = get64(i);
        } else if (L.rule == RRule::PROD) {
            L.pa = get32(i);
            L.pb = get32(i);
        }
        return L;
    }
    Edge getEdge(std::istream& i) {
        Edge e{};
        e.layer_id = get32(i);
        i.read(reinterpret_cast<char*>(&e.idx), 2);
        e.ch = i.get();
        i.get();
        e.w = getFp(i);
        e.s = getBv(i);
        return e;
    }
    Cipher getCipher(std::istream& i) {
        Cipher C;
        auto nL = get32(i), nE = get32(i);
        C.L.resize(nL);
        C.E.resize(nE);
        for (auto& L : C.L) L = getLayer(i);
        for (auto& e : C.E) e = getEdge(i);
        return C;
    }
}

std::vector<Cipher> loadCts(const std::string& path) {
    std::ifstream i(path, std::ios::binary);
    if (!i || io::get32(i) != Magic::CT || io::get32(i) != Magic::VER)
        throw std::runtime_error("bad ct header");
    std::vector<Cipher> cts(io::get64(i));
    for (auto& c : cts) c = ser::getCipher(i);
    return cts;
}

PubKey loadPk(const std::string& path) {
    std::ifstream i(path, std::ios::binary);
    if (!i || io::get32(i) != Magic::PK || io::get32(i) != Magic::VER)
        throw std::runtime_error("bad pk header");
    PubKey pk;
    pk.prm.m_bits = io::get32(i);
    pk.prm.B = io::get32(i);
    pk.prm.lpn_t = io::get32(i);
    pk.prm.lpn_n = io::get32(i);
    pk.prm.lpn_tau_num = io::get32(i);
    pk.prm.lpn_tau_den = io::get32(i);
    pk.prm.noise_entropy_bits = io::get32(i);
    pk.prm.depth_slope_bits = io::get32(i);
    uint64_t t2 = io::get64(i);
    std::memcpy(&pk.prm.tuple2_fraction, &t2, 8);
    pk.prm.edge_budget = io::get32(i);
    pk.canon_tag = io::get64(i);
    i.read(reinterpret_cast<char*>(pk.H_digest.data()), 32);
    pk.H.resize(io::get64(i));
    for (auto& h : pk.H) h = io::getBv(i);
    pk.ubk.perm.resize(io::get64(i));
    for (auto& v : pk.ubk.perm) v = io::get32(i);
    pk.ubk.inv.resize(io::get64(i));
    for (auto& v : pk.ubk.inv) v = io::get32(i);
    pk.omega_B = io::getFp(i);
    pk.powg_B.resize(io::get64(i));
    for (auto& f : pk.powg_B) f = io::getFp(i);
    return pk;
}

Fp compute_weighted_sum(const PubKey& pk, const Cipher& ct, uint32_t layer_id = 0) {
    Fp sum = fp_from_u64(0);
    for (const auto& e : ct.E) {
        if (e.layer_id != layer_id) continue;
        Fp term = fp_mul(e.w, pk.powg_B[e.idx]);
        if (e.ch == SGN_P) sum = fp_add(sum, term);
        else sum = fp_sub(sum, term);
    }
    return sum;
}

Fp pack_string_to_fp(const std::string& s) {
    uint64_t lo = 0, hi = 0;
    for (size_t i = 0; i < s.size() && i < 15; i++) {
        uint64_t b = (uint8_t)s[i];
        size_t sh = i * 8;
        if (sh < 64) lo |= b << sh;
        else hi |= b << (sh - 64);
    }
    return fp_from_words(lo, hi);
}

// Check if two Fp values are equal
bool fp_eq(const Fp& a, const Fp& b) {
    return a.lo == b.lo && a.hi == b.hi;
}

// Try to find patterns between edge weights
void analyze_edge_relationships(const PubKey& pk, const Cipher& ct, size_t ct_idx) {
    std::cout << "\n=== CT[" << ct_idx << "] Edge Relationship Analysis ===\n";

    // Collect edges by layer
    std::map<uint32_t, std::vector<const Edge*>> by_layer;
    for (const auto& e : ct.E) {
        by_layer[e.layer_id].push_back(&e);
    }

    for (const auto& [lid, edges] : by_layer) {
        std::cout << "\nLayer " << lid << " (" << edges.size() << " edges):\n";

        // Count signs
        int plus_count = 0, minus_count = 0;
        for (const auto* e : edges) {
            if (e->ch == SGN_P) plus_count++;
            else minus_count++;
        }
        std::cout << "  Signs: +" << plus_count << " -" << minus_count << "\n";

        // Look for weight ratios that might be g[i]/g[j]
        std::cout << "  Checking weight ratios...\n";
        int ratio_matches = 0;

        for (size_t i = 0; i < edges.size(); i++) {
            for (size_t j = i + 1; j < edges.size(); j++) {
                const Edge* e1 = edges[i];
                const Edge* e2 = edges[j];

                // w1/w2 = coef1/coef2
                // For N2 edges: w1/w2 = ra/rb
                // If w1 * g[idx2] = w2 * g[idx1] + something

                Fp t1 = fp_mul(e1->w, pk.powg_B[e2->idx]);
                Fp t2 = fp_mul(e2->w, pk.powg_B[e1->idx]);

                // Check if t1 = t2 (would mean coef1 * g[idx1] = coef2 * g[idx2])
                Fp diff = fp_sub(t1, t2);
                if (diff.lo == 0 && diff.hi == 0) {
                    std::cout << "    Found zero diff! e[" << i << "] vs e[" << j << "]\n";
                    ratio_matches++;
                }

                // Check if diff is a small value (might indicate structure)
                if (diff.hi == 0 && diff.lo < 1000) {
                    std::cout << "    Small diff " << diff.lo << " at e[" << i << "] vs e[" << j << "]\n";
                    ratio_matches++;
                }
            }
        }

        if (ratio_matches == 0) {
            std::cout << "  No obvious ratio patterns found\n";
        }

        // Analyze index distribution
        std::set<int> indices;
        for (const auto* e : edges) {
            indices.insert(e->idx);
        }
        std::cout << "  Unique indices: " << indices.size() << " out of " << edges.size() << " edges\n";

        // Look for opposite-sign pairs at same index (would indicate merging happened)
        std::map<int, int> plus_at_idx, minus_at_idx;
        for (const auto* e : edges) {
            if (e->ch == SGN_P) plus_at_idx[e->idx]++;
            else minus_at_idx[e->idx]++;
        }

        int both_signs = 0;
        for (const auto& [idx, cnt] : plus_at_idx) {
            if (minus_at_idx.count(idx)) both_signs++;
        }
        std::cout << "  Indices with both +/- edges: " << both_signs << "\n";
    }
}

// Try to extract R by looking for specific patterns
void try_extract_R(const PubKey& pk, const Cipher& ct, size_t ct_idx) {
    std::cout << "\n=== CT[" << ct_idx << "] R Extraction Attempt ===\n";

    // The key equation is: S = R * P
    // where S = sum(± w * g[idx])

    // For content blocks, if we know the prefix "mnemonic: ", we can
    // compute what S/P should be for various word guesses

    Fp S = compute_weighted_sum(pk, ct, 0);
    std::cout << "Weighted sum S = {0x" << std::hex << S.lo << ", 0x" << S.hi << "}\n" << std::dec;

    // Try the known prefix for block 1
    if (ct_idx == 1) {
        std::string prefix = "mnemonic: ";
        // First word candidates that start with common letters
        std::vector<std::string> test_words = {
            "abandon", "ability", "able", "about", "above",
            "zebra", "zero", "zone", "zoo",
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
        };

        std::cout << "\nTrying prefix + word combinations:\n";
        for (const auto& word : test_words) {
            std::string block1 = prefix;
            if (word.size() >= 5) {
                block1 += word.substr(0, 5);
            } else {
                block1 += word + " ";
                block1 = block1.substr(0, std::min(block1.size(), (size_t)15));
            }

            while (block1.size() < 15) block1 += '\0';

            Fp P = pack_string_to_fp(block1);
            Fp R = fp_mul(S, fp_inv(P));

            std::cout << "  \"" << block1.substr(0, 15) << "\" -> R={0x"
                      << std::hex << R.lo << ", 0x" << R.hi << "}\n" << std::dec;
        }
    }

    // For all CTs, check if any edge weight might directly be R or R^2
    std::cout << "\nChecking if any edge weight = R or R^2:\n";
    for (const auto& e : ct.E) {
        if (e.layer_id != 0) continue;

        // If w = coef * R and coef = 1, then w = R
        // Verify by checking S/w = plaintext (should be a reasonable value)

        Fp candidate_R = e.w;
        Fp candidate_P = fp_mul(S, fp_inv(candidate_R));

        // Check if candidate_P looks like ASCII text (small values)
        // 15 bytes of ASCII would have lo in reasonable range
        if (candidate_P.hi < 0x100 && candidate_P.lo != 0) {
            // Could be valid plaintext
            uint8_t bytes[15];
            uint64_t lo = candidate_P.lo, hi = candidate_P.hi;
            bool all_printable = true;
            for (int j = 0; j < 15; j++) {
                size_t sh = j * 8;
                bytes[j] = (sh < 64) ? (uint8_t)(lo >> sh) : (uint8_t)(hi >> (sh - 64));
                if (bytes[j] != 0 && (bytes[j] < 32 || bytes[j] > 126)) {
                    all_printable = false;
                }
            }

            if (all_printable) {
                std::cout << "  Edge idx=" << e.idx << " sign=" << (e.ch == SGN_P ? "+" : "-")
                          << " might give plaintext: \"";
                for (int j = 0; j < 15 && bytes[j]; j++) std::cout << (char)bytes[j];
                std::cout << "\"\n";
            }
        }
    }
}

// Analyze layer seed patterns
void analyze_layer_seeds(const std::vector<Cipher>& cts) {
    std::cout << "\n=== Layer Seed Analysis ===\n";

    for (size_t i = 0; i < cts.size(); i++) {
        std::cout << "CT[" << i << "]:\n";
        for (size_t j = 0; j < cts[i].L.size(); j++) {
            const Layer& L = cts[i].L[j];
            if (L.rule == RRule::BASE) {
                std::cout << "  L[" << j << "] BASE: ztag=" << std::hex << L.seed.ztag
                          << " nonce={" << L.seed.nonce.lo << "," << L.seed.nonce.hi << "}\n" << std::dec;
            } else if (L.rule == RRule::PROD) {
                std::cout << "  L[" << j << "] PROD: pa=" << L.pa << " pb=" << L.pb << "\n";
            }
        }
    }
}

int main(int argc, char** argv) {
    std::string dir = (argc > 1) ? argv[1] : "bounty3_data";

    std::cout << "=== Deep Analysis of Bounty3 ===\n";
    std::cout << "Directory: " << dir << "\n\n";

    auto cts = loadCts(dir + "/seed.ct");
    auto pk = loadPk(dir + "/pk.bin");

    std::cout << "Loaded " << cts.size() << " ciphertexts\n";
    std::cout << "B = " << pk.prm.B << "\n";
    std::cout << "noise_entropy_bits = " << pk.prm.noise_entropy_bits << "\n";
    std::cout << "depth_slope_bits = " << pk.prm.depth_slope_bits << "\n";
    std::cout << "tuple2_fraction = " << pk.prm.tuple2_fraction << "\n";

    // Analyze layer seeds
    analyze_layer_seeds(cts);

    // Analyze first few content ciphertexts
    for (size_t i = 1; i <= 3 && i < cts.size(); i++) {
        analyze_edge_relationships(pk, cts[i], i);
        try_extract_R(pk, cts[i], i);
    }

    return 0;
}
