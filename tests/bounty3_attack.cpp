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

// Compute sum(± w[i] * g[idx[i]]) for all edges in a cipher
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

// Try to decrypt with a guessed R value
Fp try_decrypt(const PubKey& pk, const Cipher& ct, Fp R, uint32_t layer_id = 0) {
    Fp Rinv = fp_inv(R);
    Fp sum = fp_from_u64(0);
    for (const auto& e : ct.E) {
        if (e.layer_id != layer_id) continue;
        Fp term = fp_mul(e.w, pk.powg_B[e.idx]);
        term = fp_mul(term, Rinv);
        if (e.ch == SGN_P) {
            sum = fp_add(sum, term);
        } else {
            sum = fp_sub(sum, term);
        }
    }
    return sum;
}

// Pack bytes to Fp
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

// Unpack Fp to bytes
void unpack_fp_to_bytes(const Fp& x, uint8_t* out, size_t len = 15) {
    uint64_t lo = x.lo, hi = x.hi;
    for (size_t i = 0; i < len; i++) {
        size_t sh = i * 8;
        out[i] = (sh < 64) ? (uint8_t)((lo >> sh) & 0xFF) : (uint8_t)((hi >> (sh - 64)) & 0xFF);
    }
}

// Check if bytes are printable ASCII
bool is_printable(const uint8_t* data, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        if (data[i] < 32 || data[i] >= 127) return false;
    }
    return true;
}

int main(int argc, char** argv) {
    std::string dir = (argc > 1) ? argv[1] : "bounty3_data";

    std::cout << "- bounty3 attack -\n";
    std::cout << "dir: " << dir << "\n\n";

    auto cts = loadCts(dir + "/seed.ct");
    auto pk = loadPk(dir + "/pk.bin");

    std::cout << "loaded " << cts.size() << " ciphertexts\n";
    std::cout << "pk.B = " << pk.prm.B << "\n\n";

    // The message format is: "mnemonic: WORD1 WORD2 ... WORD12, number: NNNN"
    // First block (ct[1]) should be "mnemonic: " + first 5 chars of first word

    // We know the first 10 characters: "mnemonic: "
    std::string known_prefix = "mnemonic: ";

    std::cout << "=== Analyzing ct[1] (first text block) ===\n";
    const Cipher& ct1 = cts[1];
    std::cout << "Layers: " << ct1.L.size() << ", Edges: " << ct1.E.size() << "\n";

    // Compute W = sum(± w * g[idx]) for ct[1]
    Fp W1 = compute_weighted_sum(pk, ct1, 0);
    std::cout << "W1 = {lo=" << std::hex << W1.lo << ", hi=" << W1.hi << "}\n" << std::dec;

    // For a known plaintext P, R = W / P
    // Let's try with different suffixes after "mnemonic: "

    // BIP39 word list first characters that could follow "mnemonic: "
    // We need 5 more characters. Common patterns:
    // - 3-letter word + space + 1 char: "art a", "ask b", etc.
    // - 4-letter word + space: "able ", "also ", etc.
    // - 5 letters of a longer word: "absen", "accou", etc.

    std::cout << "\n=== Brute force attack on first block ===\n";

    // Let's try some common BIP39 word prefixes
    std::vector<std::string> candidates = {
        // 4-letter words + space
        "able ", "also ", "area ", "army ", "away ", "baby ", "back ", "ball ", "band ", "bank ",
        "base ", "bear ", "best ", "bird ", "boat ", "body ", "bomb ", "bone ", "book ", "boss ",
        // 3-letter words + space + first char of next word
        "act a", "add a", "age a", "aim a", "air a", "all a", "and a", "any a", "arm a", "art a",
        "ask a", "bag a", "bar a", "bed a", "big a", "bit a", "boy a", "bug a", "bus a", "buy a",
        // Longer word prefixes
        "abili", "about", "above", "absen", "absol", "abuse", "acces", "accou", "achie", "acros",
        // Try starting with common words
        "aband", "abbey", "abbre", "abdic", "abdom", "abide", "abili", "abnor", "aboar", "aboli"
    };

    std::cout << "Testing " << candidates.size() << " candidates...\n\n";

    int found_count = 0;
    for (const auto& suffix : candidates) {
        std::string test_plain = known_prefix + suffix;
        if (test_plain.length() != 15) continue;

        Fp P = pack_bytes_to_fp((const uint8_t*)test_plain.data(), 15);

        // R = W / P
        Fp R = fp_mul(W1, fp_inv(P));

        // Now try to decrypt ct[2] with this R... but ct[2] has different R
        // Actually, we can verify by decrypting ct[1] back with this R
        Fp decrypted = try_decrypt(pk, ct1, R, 0);

        // Check if decrypted matches P
        if (decrypted.lo == P.lo && decrypted.hi == P.hi) {
            std::cout << "MATCH: \"" << test_plain << "\"\n";
            std::cout << "  R = {lo=" << std::hex << R.lo << ", hi=" << R.hi << "}\n" << std::dec;
            found_count++;
        }
    }

    if (found_count == 0) {
        std::cout << "No exact matches found with simple candidates.\n";
        std::cout << "Need to expand search or use different approach.\n";
    }

    std::cout << "\n=== Edge analysis for ct[1] ===\n";
    std::map<std::pair<int, int>, int> sign_count;  // (idx, sign) -> count
    for (const auto& e : ct1.E) {
        sign_count[{e.idx, e.ch}]++;
    }

    std::cout << "Unique (idx, sign) pairs: " << sign_count.size() << "\n";

    // Check for edges with same idx but opposite signs (potential N2 pairs)
    int potential_n2_pairs = 0;
    for (int idx = 0; idx < pk.prm.B; idx++) {
        if (sign_count.count({idx, SGN_P}) && sign_count.count({idx, SGN_M})) {
            potential_n2_pairs++;
        }
    }
    std::cout << "Positions with both signs: " << potential_n2_pairs << "\n";

    return 0;
}
