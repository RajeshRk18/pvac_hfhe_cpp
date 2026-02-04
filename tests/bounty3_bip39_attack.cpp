// BIP39-based attack on bounty3 using edge structure verification
#include <pvac/pvac.hpp>
#include <pvac/utils/text.hpp>

#include <cstdint>
#include <string>
#include <vector>
#include <iostream>
#include <fstream>
#include <filesystem>
#include <iomanip>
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

// BIP39 English wordlist (subset for testing)
std::vector<std::string> bip39_words = {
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
    "arrive", "arrow", "art", "artefact", "artist", "artwork", "ask", "aspect", "assault", "asset",
    "assist", "assume", "asthma", "athlete", "atom", "attack", "attend", "attitude", "attract", "auction",
    "audit", "august", "aunt", "author", "auto", "autumn", "average", "avocado", "avoid", "awake",
    "aware", "away", "awesome", "awful", "awkward", "axis", "baby", "bachelor", "bacon", "badge",
    "bag", "balance", "balcony", "ball", "bamboo", "banana", "banner", "bar", "barely", "bargain",
    "barrel", "base", "basic", "basket", "battle", "beach", "bean", "beauty", "because", "become",
    "beef", "before", "begin", "behave", "behind", "believe", "below", "belt", "bench", "benefit",
    "best", "betray", "better", "between", "beyond", "bicycle", "bid", "bike", "bind", "biology",
    "bird", "birth", "bitter", "black", "blade", "blame", "blanket", "blast", "bleak", "bless",
    "blind", "blood", "blossom", "blouse", "blue", "blur", "blush", "board", "boat", "body"
    // ... Full wordlist would have 2048 words
};

void load_full_bip39_wordlist(const std::string& path) {
    std::ifstream f(path);
    if (f) {
        bip39_words.clear();
        std::string word;
        while (f >> word) {
            bip39_words.push_back(word);
        }
        std::cout << "Loaded " << bip39_words.size() << " BIP39 words\n";
    }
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

Fp pack_string_to_fp(const std::string& s) {
    return pack_bytes_to_fp((const uint8_t*)s.data(), s.size());
}

void unpack_fp_to_bytes(const Fp& x, uint8_t* out, size_t len = 15) {
    uint64_t lo = x.lo, hi = x.hi;
    for (size_t i = 0; i < len; i++) {
        size_t sh = i * 8;
        out[i] = (sh < 64) ? (uint8_t)((lo >> sh) & 0xFF) : (uint8_t)((hi >> (sh - 64)) & 0xFF);
    }
}

// Compute weighted sum S = sum(± w * g[idx]) for layer 0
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

// Check if an Fp value looks "valid" (not zero, properly reduced)
bool fp_is_valid(const Fp& x) {
    if (x.lo == 0 && x.hi == 0) return false;
    if (x.hi > MASK63) return false;
    return true;
}

// For a given R candidate, compute the "coefficient" for each edge
// coef = w / R (in the field)
// Then check if edge pairs have consistent N2/N3 relationships
double verify_R_candidate(const PubKey& pk, const Cipher& ct, const Fp& R_cand, uint32_t layer_id = 0) {
    Fp R_inv = fp_inv(R_cand);

    // Collect edges for this layer with their computed coefficients
    struct EdgeInfo {
        int idx;
        uint8_t sign;
        Fp coef;  // w / R
    };
    std::vector<EdgeInfo> edges;

    for (const auto& e : ct.E) {
        if (e.layer_id != layer_id) continue;
        Fp coef = fp_mul(e.w, R_inv);
        edges.push_back({e.idx, e.ch, coef});
    }

    if (edges.size() < 2) return 0.0;

    // For N2 pairs (opposite signs), check: coef_a * g[a] - coef_b * g[b] = delta
    // The deltas should be non-zero random values
    // But the key property: for signature edges, the weighted sum of coefs * g equals va

    // Compute sum of (sign * coef * g[idx])
    Fp coef_sum = fp_from_u64(0);
    for (const auto& ei : edges) {
        Fp term = fp_mul(ei.coef, pk.powg_B[ei.idx]);
        if (ei.sign == SGN_P) coef_sum = fp_add(coef_sum, term);
        else coef_sum = fp_sub(coef_sum, term);
    }

    // coef_sum should equal va = plaintext - noise_agg
    // For a valid R, this should be a proper field element

    // Count opposite-sign pairs (potential N2 edges)
    int opposite_pairs = 0;
    for (size_t i = 0; i < edges.size(); i++) {
        for (size_t j = i + 1; j < edges.size(); j++) {
            if (edges[i].sign != edges[j].sign) {
                opposite_pairs++;
            }
        }
    }

    // A simple heuristic: valid R should produce well-distributed coefficients
    // Wrong R would produce random-looking coefficients with no structure

    // Return a "score" based on structural properties
    double score = 1.0;

    // Check if coef_sum has reasonable magnitude
    if (!fp_is_valid(coef_sum)) score *= 0.1;

    return score;
}

int main(int argc, char** argv) {
    std::string dir = (argc > 1) ? argv[1] : "bounty3_data";
    std::string wordlist = (argc > 2) ? argv[2] : "bip39_wordlist.txt";

    std::cout << "- BIP39 Attack on Bounty3 -\n";
    std::cout << "dir: " << dir << "\n";

    // Try to load full wordlist
    load_full_bip39_wordlist(wordlist);

    auto cts = loadCts(dir + "/seed.ct");
    auto pk = loadPk(dir + "/pk.bin");

    std::cout << "Loaded " << cts.size() << " ciphertexts\n";
    std::cout << "pk.B = " << pk.prm.B << "\n\n";

    // Compute weighted sums for each content block
    std::cout << "Computing weighted sums:\n";
    std::vector<Fp> S;
    for (size_t i = 1; i < cts.size(); i++) {
        Fp s = compute_weighted_sum(pk, cts[i], 0);
        S.push_back(s);
        std::cout << "  S[" << i << "] = {0x" << std::hex << s.lo << ", 0x" << s.hi << "}\n" << std::dec;
    }
    std::cout << "\n";

    // Block 1 contains: "mnemonic: " + first 5 chars of WORD1
    // The prefix "mnemonic: " is 10 characters
    std::string prefix = "mnemonic: ";

    std::cout << "Testing BIP39 words for block 1...\n";
    std::cout << "Prefix: \"" << prefix << "\" (10 chars)\n";
    std::cout << "Block 1 plaintext: \"" << prefix << "XXXXX\" (15 chars total)\n\n";

    // For each BIP39 word, try it as the first word
    struct Candidate {
        std::string word;
        Fp R;
        double score;
    };
    std::vector<Candidate> candidates;

    for (const auto& word : bip39_words) {
        // Block 1 plaintext = "mnemonic: " + first 5 chars of word
        std::string block1;
        if (word.size() >= 5) {
            block1 = prefix + word.substr(0, 5);
        } else {
            // Word is shorter than 5 chars, pad with space and next word start
            block1 = prefix + word + " ";
            while (block1.size() < 15) block1 += "?";  // placeholder
            block1 = block1.substr(0, 15);
        }

        Fp P1 = pack_string_to_fp(block1);

        // Compute R = S / P = S * P^{-1}
        Fp P1_inv = fp_inv(P1);
        Fp R_cand = fp_mul(S[0], P1_inv);

        // Verify R using ciphertext structure
        double score = verify_R_candidate(pk, cts[1], R_cand, 0);

        candidates.push_back({word, R_cand, score});
    }

    // Sort by score (highest first)
    std::sort(candidates.begin(), candidates.end(),
              [](const Candidate& a, const Candidate& b) { return a.score > b.score; });

    std::cout << "Top 20 candidates:\n";
    for (size_t i = 0; i < std::min((size_t)20, candidates.size()); i++) {
        const auto& c = candidates[i];
        std::cout << "  " << std::setw(12) << c.word
                  << " R={0x" << std::hex << c.R.lo << ", 0x" << c.R.hi << "}"
                  << " score=" << std::dec << c.score << "\n";
    }

    // Now let's try a different approach: look for any patterns in block relationships
    std::cout << "\n--- Cross-block analysis ---\n";

    // If we knew the full message, we could verify by checking all blocks
    // Let's try some common test mnemonics
    std::vector<std::string> test_seeds = {
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong",
        "legal winner thank year wave sausage worth useful legal winner thank yellow"
    };

    for (const auto& seed : test_seeds) {
        std::string full_msg = "mnemonic: " + seed + ", number: 1";
        std::cout << "\nTesting: " << full_msg.substr(0, 50) << "...\n";

        // Check each block
        for (size_t i = 0; i < 8 && i * 15 < full_msg.size(); i++) {
            size_t start = i * 15;
            size_t take = std::min((size_t)15, full_msg.size() - start);
            std::string block = full_msg.substr(start, take);
            while (block.size() < 15) block += '\0';

            Fp P = pack_string_to_fp(block);
            Fp P_inv = fp_inv(P);
            Fp R = fp_mul(S[i], P_inv);

            std::cout << "  Block " << (i+1) << ": \"" << full_msg.substr(start, std::min(take, (size_t)15))
                      << "\" R={0x" << std::hex << R.lo << ", 0x" << R.hi << "}\n" << std::dec;
        }
    }

    return 0;
}
