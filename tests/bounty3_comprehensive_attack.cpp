// Comprehensive attack on bounty3 - try common mnemonics and patterns
#include <pvac/pvac.hpp>
#include <pvac/utils/text.hpp>

#include <cstdint>
#include <string>
#include <vector>
#include <iostream>
#include <fstream>
#include <iomanip>
#include <algorithm>
#include <set>
#include <sstream>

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

std::vector<std::string> bip39_words;

void load_wordlist(const std::string& path) {
    std::ifstream f(path);
    if (f) {
        bip39_words.clear();
        std::string word;
        while (f >> word) {
            bip39_words.push_back(word);
        }
    }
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

std::string fp_to_string(const Fp& x) {
    std::string s;
    uint64_t lo = x.lo, hi = x.hi;
    for (int j = 0; j < 15; j++) {
        size_t sh = j * 8;
        char c = (sh < 64) ? (char)(lo >> sh) : (char)(hi >> (sh - 64));
        s += c;
    }
    return s;
}

bool fp_eq(const Fp& a, const Fp& b) {
    return a.lo == b.lo && a.hi == b.hi;
}

// Generate common test mnemonics
std::vector<std::string> generate_test_mnemonics() {
    std::vector<std::string> result;

    // Standard test vectors
    result.push_back("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about");
    result.push_back("zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong");
    result.push_back("legal winner thank year wave sausage worth useful legal winner thank yellow");
    result.push_back("letter advice cage absurd amount doctor acoustic avoid letter advice cage above");
    result.push_back("void come effort suffer camp survey warrior heavy shoot primary clutch crush open amazing screen patrol group space point ten exist slush involve unfold");

    // Try single-word repeated 12 times (only valid for words where checksum works)
    // Common words that might work
    std::vector<std::string> common = {"abandon", "zoo", "test", "example", "wallet"};
    for (const auto& w : common) {
        std::string mnem;
        for (int i = 0; i < 12; i++) {
            if (i > 0) mnem += " ";
            mnem += w;
        }
        result.push_back(mnem);
    }

    // First 12 words in order
    if (bip39_words.size() >= 12) {
        std::string seq;
        for (int i = 0; i < 12; i++) {
            if (i > 0) seq += " ";
            seq += bip39_words[i];
        }
        result.push_back(seq);
    }

    return result;
}

// Check if a message candidate matches the ciphertext
bool check_message(const std::string& msg, const std::vector<Fp>& S, const PubKey& pk) {
    // Compute R values for each block
    std::vector<Fp> Rs;
    size_t pos = 0;
    int block_idx = 0;

    while (pos < msg.size() && block_idx < (int)S.size()) {
        size_t take = std::min((size_t)15, msg.size() - pos);
        std::string block = msg.substr(pos, take);
        while (block.size() < 15) block += '\0';

        Fp P = pack_string_to_fp(block);
        Fp R = fp_mul(S[block_idx], fp_inv(P));
        Rs.push_back(R);

        pos += 15;
        block_idx++;
    }

    // Check if R values are consistent (they should all be different but "reasonable")
    // For now, just print them
    return true;
}

// Try to reverse-engineer plaintext from R patterns
void analyze_R_patterns(const std::vector<Fp>& S, const PubKey& pk) {
    std::cout << "\n=== Analyzing R patterns ===\n";

    // For block 1, we know it starts with "mnemonic: "
    std::string prefix = "mnemonic: ";

    // Try all 2048 BIP39 words as the first word
    std::cout << "Trying all BIP39 words for first word...\n";

    struct Candidate {
        std::string word;
        Fp R;
        int special_bits;  // count of special bit patterns
    };
    std::vector<Candidate> candidates;

    for (const auto& word : bip39_words) {
        std::string block1 = prefix;
        size_t chars_from_word = std::min((size_t)5, word.size());
        block1 += word.substr(0, chars_from_word);

        // If word is short, add space and check
        if (word.size() < 5) {
            block1 += " ";
        }

        while (block1.size() < 15) block1 += '\0';
        block1 = block1.substr(0, 15);

        Fp P1 = pack_string_to_fp(block1);
        Fp R1 = fp_mul(S[0], fp_inv(P1));

        // Count "special" bit patterns in R
        int special = 0;

        // Check if R has many zeros or ones
        int zeros_lo = __builtin_popcountll(~R1.lo);
        int zeros_hi = __builtin_popcountll(~R1.hi);
        int ones_lo = __builtin_popcountll(R1.lo);
        int ones_hi = __builtin_popcountll(R1.hi);

        // Look for R with unusual patterns
        if (zeros_lo > 50 || zeros_hi > 50) special += 10;
        if (ones_lo > 50 || ones_hi > 50) special += 10;

        // Check if R is a small value
        if (R1.hi == 0 && R1.lo < 0x10000) special += 100;

        // Check if R has repeating byte patterns
        uint8_t bytes[16];
        uint64_t lo = R1.lo, hi = R1.hi;
        for (int j = 0; j < 8; j++) bytes[j] = (lo >> (j*8)) & 0xFF;
        for (int j = 0; j < 8; j++) bytes[8+j] = (hi >> (j*8)) & 0xFF;

        std::set<uint8_t> unique_bytes(bytes, bytes + 16);
        if (unique_bytes.size() < 4) special += 50;  // few unique bytes

        candidates.push_back({word, R1, special});
    }

    // Sort by special score
    std::sort(candidates.begin(), candidates.end(),
              [](const Candidate& a, const Candidate& b) { return a.special_bits > b.special_bits; });

    std::cout << "\nTop candidates by unusual R patterns:\n";
    for (size_t i = 0; i < std::min((size_t)30, candidates.size()); i++) {
        const auto& c = candidates[i];
        std::cout << "  " << std::setw(12) << c.word
                  << " R={0x" << std::hex << c.R.lo << ", 0x" << c.R.hi << "}"
                  << " special=" << std::dec << c.special_bits << "\n";
    }
}

int main(int argc, char** argv) {
    std::string dir = (argc > 1) ? argv[1] : "bounty3_data";
    std::string wordlist = (argc > 2) ? argv[2] : "bip39_wordlist.txt";

    std::cout << "=== Comprehensive Bounty3 Attack ===\n";

    load_wordlist(wordlist);
    std::cout << "Loaded " << bip39_words.size() << " BIP39 words\n";

    auto cts = loadCts(dir + "/seed.ct");
    auto pk = loadPk(dir + "/pk.bin");

    std::cout << "Loaded " << cts.size() << " ciphertexts\n\n";

    // Compute weighted sums for content blocks
    std::vector<Fp> S;
    for (size_t i = 1; i < cts.size(); i++) {
        S.push_back(compute_weighted_sum(pk, cts[i], 0));
    }

    // Test common mnemonics
    std::cout << "=== Testing common mnemonics ===\n";
    auto test_mnems = generate_test_mnemonics();

    for (const auto& mnem : test_mnems) {
        std::vector<int> numbers = {1, 123, 1234, 6666, 60000, 666666};

        for (int num : numbers) {
            std::string msg = "mnemonic: " + mnem + ", number: " + std::to_string(num);

            // Check message length vs number of blocks
            size_t expected_blocks = (msg.size() + 14) / 15;
            if (expected_blocks != S.size()) continue;

            std::cout << "\nTesting: " << msg.substr(0, 60) << "...\n";
            std::cout << "  Length: " << msg.size() << " bytes, " << expected_blocks << " blocks\n";

            // Compute R for each block
            size_t pos = 0;
            for (size_t i = 0; i < S.size() && pos < msg.size(); i++) {
                size_t take = std::min((size_t)15, msg.size() - pos);
                std::string block = msg.substr(pos, take);
                while (block.size() < 15) block += '\0';

                Fp P = pack_string_to_fp(block);
                Fp R = fp_mul(S[i], fp_inv(P));

                std::cout << "  R[" << i << "] = {0x" << std::hex << R.lo << ", 0x" << R.hi << "}\n" << std::dec;
                pos += 15;
            }
        }
    }

    // Analyze R patterns
    analyze_R_patterns(S, pk);

    return 0;
}
