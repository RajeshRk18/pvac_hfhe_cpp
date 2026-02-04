#include <pvac/pvac.hpp>
#include <pvac/utils/text.hpp>

#include <cstdint>
#include <string>
#include <vector>
#include <iostream>
#include <fstream>
#include <filesystem>
#include <iomanip>
#include <set>
#include <map>
#include <algorithm>
#include <cmath>

using namespace pvac;
namespace fs = std::filesystem;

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
        if (e.ch == SGN_P) {
            sum = fp_add(sum, term);
        } else {
            sum = fp_sub(sum, term);
        }
    }
    return sum;
}

Fp pack_bytes_to_fp(const uint8_t* p, size_t len) {
    uint64_t lo = 0, hi = 0;
    for (size_t i = 0; i < len && i < 15; i++) {
        uint64_t b = p[i];
        size_t sh = i * 8;
        if (sh < 64) lo |= b << sh;
        else hi |= b << (sh - 64);
    }
    return fp_from_words(lo, hi);
}

void unpack_fp_to_bytes(const Fp& x, uint8_t* out, size_t len = 15) {
    uint64_t lo = x.lo, hi = x.hi;
    for (size_t i = 0; i < len; i++) {
        size_t sh = i * 8;
        out[i] = (sh < 64) ? (uint8_t)((lo >> sh) & 0xFF) : (uint8_t)((hi >> (sh - 64)) & 0xFF);
    }
}

// BIP39 word list (subset for testing)
const std::vector<std::string> BIP39_WORDS = {
    "abandon", "ability", "able", "about", "above", "absent", "absorb", "abstract", "absurd", "abuse",
    "access", "accident", "account", "accuse", "achieve", "acid", "acoustic", "acquire", "across", "act",
    "action", "actor", "actress", "actual", "adapt", "add", "addict", "address", "adjust", "admit",
    "adult", "advance", "advice", "aerobic", "affair", "afford", "afraid", "again", "age", "agent",
    "agree", "ahead", "aim", "air", "airport", "aisle", "alarm", "album", "alcohol", "alert",
    "alien", "all", "alley", "allow", "almost", "alone", "alpha", "already", "also", "alter",
    "always", "amateur", "amazing", "among", "amount", "amused", "analyst", "anchor", "ancient", "anger",
    "angle", "angry", "animal", "ankle", "announce", "annual", "another", "answer", "antenna", "antique",
    "anxiety", "any", "apart", "apology", "appear", "apple", "approve", "april", "arch", "arctic",
    "area", "arena", "argue", "arm", "armed", "armor", "army", "around", "arrange", "arrest",
    // Add more as needed, or load from file
};

int main(int argc, char** argv) {
    std::string dir = (argc > 1) ? argv[1] : "bounty3_data";

    std::cout << "- bounty3 deep analysis -\n";
    std::cout << "dir: " << dir << "\n\n";

    auto cts = loadCts(dir + "/seed.ct");
    auto pk = loadPk(dir + "/pk.bin");

    std::cout << "Loaded " << cts.size() << " ciphertexts\n";
    std::cout << "pk.B = " << pk.prm.B << "\n";
    std::cout << "pk.canon_tag = 0x" << std::hex << pk.canon_tag << std::dec << "\n\n";

    // Analyze each ciphertext structure
    std::cout << "=== Ciphertext Structure ===\n";
    for (size_t i = 0; i < cts.size(); ++i) {
        const Cipher& ct = cts[i];
        std::cout << "ct[" << i << "]: L=" << ct.L.size() << " E=" << ct.E.size();

        if (ct.L.size() > 0 && ct.L[0].rule == RRule::BASE) {
            std::cout << " nonce_lo=0x" << std::hex << ct.L[0].seed.nonce.lo;
            std::cout << " nonce_hi=0x" << ct.L[0].seed.nonce.hi << std::dec;
        }
        std::cout << "\n";
    }

    // Compute weighted sums for each ciphertext
    std::cout << "\n=== Weighted Sums (S = sum(±w*g)) ===\n";
    std::vector<Fp> sums;
    for (size_t i = 0; i < cts.size(); ++i) {
        const Cipher& ct = cts[i];
        if (ct.L.size() == 1) {
            Fp S = compute_weighted_sum(pk, ct, 0);
            sums.push_back(S);
            std::cout << "ct[" << i << "]: S = {0x" << std::hex << S.lo << ", 0x" << S.hi << "}\n" << std::dec;
        } else {
            std::cout << "ct[" << i << "]: (multi-layer, skipped)\n";
        }
    }

    // Try to find relationships between sums
    std::cout << "\n=== Looking for relationships ===\n";

    // Known prefix: "mnemonic: " for ct[1]
    std::string known_prefix = "mnemonic: ";

    // For each BIP39 word, try as first word
    std::cout << "\n=== Testing BIP39 words for first block ===\n";

    Fp S1 = compute_weighted_sum(pk, cts[1], 0);

    std::vector<std::pair<std::string, Fp>> valid_candidates;

    for (const auto& word : BIP39_WORDS) {
        std::string suffix;
        if (word.length() <= 4) {
            suffix = word + " ";  // word + space
            if (suffix.length() < 5) continue;  // Need exactly 5 chars
        } else if (word.length() == 5) {
            suffix = word;
        } else {
            suffix = word.substr(0, 5);  // First 5 chars of longer word
        }

        if (suffix.length() != 5) continue;

        std::string test_plain = known_prefix + suffix;
        Fp P = pack_bytes_to_fp((const uint8_t*)test_plain.data(), 15);

        // R = S / P (assuming S = R * P)
        Fp R = fp_mul(S1, fp_inv(P));

        valid_candidates.push_back({test_plain, R});
    }

    std::cout << "Found " << valid_candidates.size() << " candidate first blocks\n";

    // Show first few candidates
    std::cout << "\nFirst 10 candidates:\n";
    for (size_t i = 0; i < std::min((size_t)10, valid_candidates.size()); ++i) {
        std::cout << "  \"" << valid_candidates[i].first << "\" -> R = {0x"
                  << std::hex << valid_candidates[i].second.lo << ", 0x"
                  << valid_candidates[i].second.hi << "}\n" << std::dec;
    }

    // Analyze edge weight distribution
    std::cout << "\n=== Edge Weight Analysis for ct[1] ===\n";
    const Cipher& ct1 = cts[1];
    std::vector<Fp> weights;
    for (const auto& e : ct1.E) {
        if (e.layer_id == 0) {
            weights.push_back(e.w);
        }
    }

    std::cout << "Number of layer-0 edges: " << weights.size() << "\n";

    // Check if any weights are "special" (small, equal, etc.)
    for (size_t i = 0; i < weights.size(); ++i) {
        if (weights[i].hi == 0 && weights[i].lo < 1000) {
            std::cout << "  Edge " << i << " has small weight: " << weights[i].lo << "\n";
        }
    }

    // Check for duplicate weights
    std::map<std::pair<uint64_t, uint64_t>, int> weight_counts;
    for (const auto& w : weights) {
        weight_counts[{w.lo, w.hi}]++;
    }
    int duplicates = 0;
    for (const auto& [k, v] : weight_counts) {
        if (v > 1) {
            duplicates++;
            std::cout << "  Duplicate weight: {0x" << std::hex << k.first << ", 0x" << k.second << "} appears " << std::dec << v << " times\n";
        }
    }
    if (duplicates == 0) {
        std::cout << "  No duplicate weights found\n";
    }

    // Check weight ratios
    std::cout << "\n=== Weight Ratio Analysis ===\n";
    if (weights.size() >= 2) {
        Fp ratio = fp_mul(weights[0], fp_inv(weights[1]));
        std::cout << "w[0]/w[1] = {0x" << std::hex << ratio.lo << ", 0x" << ratio.hi << "}\n" << std::dec;
    }

    return 0;
}
