// Try well-known test mnemonics
#include <pvac/pvac.hpp>
#include <pvac/utils/text.hpp>

#include <cstdint>
#include <string>
#include <vector>
#include <iostream>
#include <fstream>
#include <filesystem>
#include <iomanip>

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

// Try a candidate message and check consistency
void try_message(const std::string& msg, const std::vector<Cipher>& cts, const PubKey& pk) {
    std::cout << "Trying message: \"" << msg.substr(0, 50) << "...\"\n";
    std::cout << "Message length: " << msg.size() << "\n";

    // Check if length matches (8 content blocks = 106-120 bytes)
    if (msg.size() < 106 || msg.size() > 120) {
        std::cout << "  Length out of range for 8 blocks\n\n";
        return;
    }

    // Compute R for each block
    std::vector<Fp> Rs;
    for (size_t i = 0; i < 8; ++i) {
        size_t start = i * 15;
        size_t take = std::min((size_t)15, msg.size() - start);
        if (start >= msg.size()) {
            std::cout << "  Block " << (i+1) << " out of range\n";
            break;
        }

        Fp P = pack_bytes_to_fp((const uint8_t*)msg.data() + start, take);
        Fp S = compute_weighted_sum(pk, cts[i+1], 0);
        Fp R = fp_mul(S, fp_inv(P));
        Rs.push_back(R);

        std::cout << "  Block " << (i+1) << ": R = {0x" << std::hex << R.lo << ", 0x" << R.hi << "}\n" << std::dec;
    }

    std::cout << "\n";
}

int main(int argc, char** argv) {
    std::string dir = (argc > 1) ? argv[1] : "bounty3_data";

    std::cout << "- Test Known Mnemonics -\n";
    std::cout << "dir: " << dir << "\n\n";

    auto cts = loadCts(dir + "/seed.ct");
    auto pk = loadPk(dir + "/pk.bin");

    std::cout << "Loaded " << cts.size() << " ciphertexts\n\n";

    // Test mnemonics
    std::vector<std::string> test_mnemonics = {
        // Standard test mnemonics
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong",
        "legal winner thank year wave sausage worth useful legal winner thank yellow",
        "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
        "void come effort suffer camp survey warrior heavy shoot primary clutch crush open amazing screen patrol group space point ten exist slush involve unfold",
    };

    // Test different number values
    std::vector<std::string> numbers = {"1", "123", "1234", "12345", "6666", "60000"};

    for (const auto& mnemonic : test_mnemonics) {
        for (const auto& num : numbers) {
            std::string msg = "mnemonic: " + mnemonic + ", number: " + num;
            try_message(msg, cts, pk);
        }
    }

    return 0;
}
