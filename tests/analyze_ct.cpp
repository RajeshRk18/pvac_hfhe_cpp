// Detailed ciphertext analyzer for bounty3

#include <pvac/pvac.hpp>
#include <pvac/utils/text.hpp>

#include <cstdint>
#include <string>
#include <vector>
#include <iostream>
#include <fstream>
#include <filesystem>
#include <iomanip>
#include <map>
#include <set>
#include <algorithm>

using namespace pvac;
namespace fs = std::filesystem;

namespace Magic {
    constexpr uint32_t CT  = 0x66699666;
    constexpr uint32_t SK  = 0x66666999;
    constexpr uint32_t PK  = 0x06660666;
    constexpr uint32_t VER = 1;
}

namespace io {
    auto get32 = [](std::istream& i) -> uint32_t {
        uint32_t x = 0;
        i.read(reinterpret_cast<char*>(&x), 4);
        return x;
    };

    auto get64 = [](std::istream& i) -> uint64_t {
        uint64_t x = 0;
        i.read(reinterpret_cast<char*>(&x), 8);
        return x;
    };

    auto getBv = [](std::istream& i) -> BitVec {
        auto b = BitVec::make((int)get32(i));
        for (size_t j = 0; j < (b.nbits + 63) / 64; ++j) b.w[j] = get64(i);
        return b;
    };

    auto getFp = [](std::istream& i) -> Fp {
        return { get64(i), get64(i) };
    };
}

namespace ser {
    using namespace io;

    auto getLayer = [](std::istream& i) -> Layer {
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
    };

    auto getEdge = [](std::istream& i) -> Edge {
        Edge e{};
        e.layer_id = get32(i);
        i.read(reinterpret_cast<char*>(&e.idx), 2);
        e.ch = i.get();
        i.get();
        e.w = getFp(i);
        e.s = getBv(i);
        return e;
    };

    auto getCipher = [](std::istream& i) -> Cipher {
        Cipher C;
        auto nL = get32(i), nE = get32(i);
        C.L.resize(nL);
        C.E.resize(nE);
        for (auto& L : C.L) L = getLayer(i);
        for (auto& e : C.E) e = getEdge(i);
        return C;
    };
}

auto loadCts = [](const std::string& path) -> std::vector<Cipher> {
    std::ifstream i(path, std::ios::binary);
    if (!i) throw std::runtime_error("cannot open " + path);
    auto magic = io::get32(i);
    auto ver = io::get32(i);
    if (magic != Magic::CT || ver != Magic::VER)
        throw std::runtime_error("bad ct header");
    std::vector<Cipher> cts(io::get64(i));
    for (auto& c : cts) c = ser::getCipher(i);
    return cts;
};

auto loadPk = [](const std::string& path) -> PubKey {
    std::ifstream i(path, std::ios::binary);
    if (!i) throw std::runtime_error("cannot open " + path);
    auto magic = io::get32(i);
    auto ver = io::get32(i);
    if (magic != Magic::PK || ver != Magic::VER)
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
    pk.prm.tuple2_fraction = io::get64(i);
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
};

void printFp(const Fp& f, const std::string& prefix = "") {
    std::cout << prefix << "0x" << std::hex << std::setfill('0')
              << std::setw(16) << f.hi << std::setw(16) << f.lo << std::dec;
}

int main(int argc, char** argv) {
    std::string dir = (argc > 1) ? argv[1] : "bounty3_data";

    std::cout << "=== PVAC Ciphertext Analyzer ===" << std::endl;
    std::cout << "Dir: " << dir << std::endl << std::endl;

    auto cts = loadCts(dir + "/seed.ct");
    auto pk = loadPk(dir + "/pk.bin");

    std::cout << "Public key parameters:" << std::endl;
    std::cout << "  B = " << pk.prm.B << std::endl;
    std::cout << "  m_bits = " << pk.prm.m_bits << std::endl;
    std::cout << "  lpn_t = " << pk.prm.lpn_t << std::endl;
    std::cout << "  lpn_n = " << pk.prm.lpn_n << std::endl;
    std::cout << "  tau = " << pk.prm.lpn_tau_num << "/" << pk.prm.lpn_tau_den << std::endl;
    std::cout << "  canon_tag = 0x" << std::hex << pk.canon_tag << std::dec << std::endl;
    std::cout << std::endl;

    std::cout << "Loaded " << cts.size() << " ciphertexts" << std::endl << std::endl;

    // Estimate message length
    // ct[0] is length, ct[1..n] are 15-byte blocks
    size_t min_len = (cts.size() - 2) * 15 + 1;
    size_t max_len = (cts.size() - 1) * 15;
    std::cout << "Estimated message length: " << min_len << " - " << max_len << " bytes" << std::endl << std::endl;

    // Analyze each ciphertext
    for (size_t ci = 0; ci < cts.size(); ++ci) {
        const Cipher& C = cts[ci];
        std::cout << "=== Ciphertext " << ci << " ===" << std::endl;
        std::cout << "  Layers: " << C.L.size() << std::endl;
        std::cout << "  Edges: " << C.E.size() << std::endl;

        // Analyze layers
        for (size_t li = 0; li < C.L.size(); ++li) {
            const Layer& L = C.L[li];
            std::cout << "  Layer " << li << ": ";
            if (L.rule == RRule::BASE) {
                std::cout << "BASE seed={ztag=0x" << std::hex << L.seed.ztag
                          << ", nonce=(" << L.seed.nonce.lo << "," << L.seed.nonce.hi << ")}"
                          << std::dec << std::endl;
            } else {
                std::cout << "PROD pa=" << L.pa << " pb=" << L.pb << std::endl;
            }
        }

        // Analyze edges by layer
        std::map<uint32_t, std::vector<const Edge*>> edges_by_layer;
        for (const auto& e : C.E) {
            edges_by_layer[e.layer_id].push_back(&e);
        }

        for (const auto& [lid, edges] : edges_by_layer) {
            std::cout << "  Layer " << lid << " edges (" << edges.size() << "):" << std::endl;

            // Count by index and sign
            std::map<uint16_t, int> idx_count;
            int pos_count = 0, neg_count = 0;

            for (const auto* e : edges) {
                idx_count[e->idx]++;
                if (e->ch == SGN_P) pos_count++;
                else neg_count++;
            }

            std::cout << "    Signs: +" << pos_count << " / -" << neg_count << std::endl;

            // Show first few edges in detail
            int shown = 0;
            for (const auto* e : edges) {
                if (shown++ >= 5) break;
                std::cout << "    Edge: idx=" << e->idx
                          << " sign=" << (e->ch == SGN_P ? "+" : "-");
                printFp(e->w, " w=");
                std::cout << " s.popcnt=" << e->s.popcnt() << std::endl;
            }
            if (edges.size() > 5) {
                std::cout << "    ... and " << (edges.size() - 5) << " more" << std::endl;
            }
        }

        std::cout << std::endl;
    }

    // Now try to find patterns that might reveal R
    std::cout << "=== Pattern Analysis ===" << std::endl;

    // For single-layer ciphertexts (text blocks), analyze edge relationships
    for (size_t ci = 1; ci < cts.size(); ++ci) {
        const Cipher& C = cts[ci];
        if (C.L.size() != 1) continue;

        std::cout << "CT[" << ci << "] edge weights:" << std::endl;

        // All edges have w = coef * R
        // So w_i / w_j = coef_i / coef_j (R cancels)
        // If we can find two edges where we know the coef ratio...

        // Check for pairs with same idx (merged edges)
        std::map<std::pair<uint16_t, uint8_t>, std::vector<const Edge*>> by_idx_sign;
        for (const auto& e : C.E) {
            by_idx_sign[{e.idx, e.ch}].push_back(&e);
        }

        for (const auto& [key, edges] : by_idx_sign) {
            if (edges.size() > 1) {
                std::cout << "  DUPLICATE idx=" << key.first
                          << " sign=" << (key.second == SGN_P ? "+" : "-")
                          << " count=" << edges.size() << std::endl;
            }
        }
    }

    // Look for relationships between powg_B values
    std::cout << std::endl << "=== Generator Analysis ===" << std::endl;
    std::cout << "pk.powg_B[0] = ";
    printFp(pk.powg_B[0], "");
    std::cout << std::endl;
    std::cout << "pk.powg_B[1] = ";
    printFp(pk.powg_B[1], "");
    std::cout << std::endl;

    // Verify g^B = 1
    std::cout << "pk.powg_B[" << pk.prm.B-1 << "] * g = should give 1" << std::endl;
    Fp gB = fp_mul(pk.powg_B[pk.prm.B - 1], pk.powg_B[1]);
    printFp(gB, "g^B = ");
    std::cout << std::endl;

    return 0;
}
