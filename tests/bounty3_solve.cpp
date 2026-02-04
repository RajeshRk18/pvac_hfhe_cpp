// Bounty3 solver - uses BIP39 structure to brute force the mnemonic
// The approach: guess the first word, compute R, then verify by checking
// if the message structure is consistent with BIP39 format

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
#include <algorithm>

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
        if (e.ch == SGN_P) sum = fp_add(sum, term);
        else sum = fp_sub(sum, term);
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

// Full BIP39 English word list (2048 words)
// This is a subset - you'd need the full list for a complete solution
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
    "arrive", "arrow", "art", "artefact", "artist", "artwork", "ask", "aspect", "assault", "asset",
    // ... (abbreviated for code size)
};

// Generate all possible 5-char suffixes for ct[1]
std::vector<std::string> generate_first_block_suffixes(const std::vector<std::string>& words) {
    std::set<std::string> suffixes_set;

    for (const auto& word : words) {
        // Case 1: 4-letter word + space
        if (word.length() == 4) {
            suffixes_set.insert(word + " ");
        }
        // Case 2: 3-letter word + space + first letter of any word
        else if (word.length() == 3) {
            for (char c = 'a'; c <= 'z'; ++c) {
                suffixes_set.insert(word + " " + c);
            }
        }
        // Case 3: 5-letter word exactly
        else if (word.length() == 5) {
            suffixes_set.insert(word);
        }
        // Case 4: First 5 chars of longer word
        else if (word.length() > 5) {
            suffixes_set.insert(word.substr(0, 5));
        }
    }

    return std::vector<std::string>(suffixes_set.begin(), suffixes_set.end());
}

int main(int argc, char** argv) {
    std::string dir = (argc > 1) ? argv[1] : "bounty3_data";

    std::cout << "- Bounty3 Solver -\n";
    std::cout << "dir: " << dir << "\n\n";

    auto cts = loadCts(dir + "/seed.ct");
    auto pk = loadPk(dir + "/pk.bin");

    std::cout << "Loaded " << cts.size() << " ciphertexts\n\n";

    // Compute weighted sums for all content ciphertexts
    std::vector<Fp> sums;
    for (size_t i = 1; i < cts.size(); ++i) {
        sums.push_back(compute_weighted_sum(pk, cts[i], 0));
    }

    std::cout << "Known prefix: \"mnemonic: \" (10 chars)\n";
    std::cout << "Need to find: 5 more chars for first block\n\n";

    // Generate all possible first block suffixes
    auto suffixes = generate_first_block_suffixes(BIP39_WORDS);
    std::cout << "Generated " << suffixes.size() << " possible suffixes\n\n";

    // Try each suffix and compute R
    std::string known_prefix = "mnemonic: ";

    std::cout << "Testing suffixes...\n";

    int count = 0;
    for (const auto& suffix : suffixes) {
        if (suffix.length() != 5) continue;

        std::string test_plain = known_prefix + suffix;
        Fp P = pack_bytes_to_fp((const uint8_t*)test_plain.data(), 15);

        // R = S / P
        Fp R = fp_mul(sums[0], fp_inv(P));

        // This R is valid for this P in ct[1]
        // But we can't verify if it's the "correct" R without additional info

        ++count;
        if (count <= 20) {
            std::cout << "  \"" << test_plain << "\" -> R.lo = 0x" << std::hex << R.lo << std::dec << "\n";
        }
    }

    std::cout << "\nTotal candidates tested: " << count << "\n";

    std::cout << "\n=== Analysis ===\n";
    std::cout << "Each candidate produces a valid (plaintext, R) pair for ct[1].\n";
    std::cout << "To find the correct one, we need additional constraints:\n";
    std::cout << "1. The full message must be a valid 12-word BIP39 mnemonic\n";
    std::cout << "2. The message must end with ', number: NNNN' format\n";
    std::cout << "3. The total length must match what ct[0] encodes\n\n";

    // Try a specific approach: look for patterns in the weighted sums
    std::cout << "=== Looking for patterns in weighted sums ===\n";

    // Check if any sums have special relationships
    for (size_t i = 0; i < sums.size(); ++i) {
        for (size_t j = i + 1; j < sums.size(); ++j) {
            Fp ratio = fp_mul(sums[i], fp_inv(sums[j]));
            // Check if ratio is a small integer
            if (ratio.hi == 0 && ratio.lo < 100) {
                std::cout << "S[" << i+1 << "]/S[" << j+1 << "] = " << ratio.lo << "\n";
            }
        }
    }

    // Check for sums that might indicate specific values
    std::cout << "\n=== Sum magnitudes ===\n";
    for (size_t i = 0; i < sums.size(); ++i) {
        std::cout << "S[" << i+1 << "] = {hi=0x" << std::hex << sums[i].hi
                  << ", lo=0x" << sums[i].lo << "}\n" << std::dec;
    }

    return 0;
}
