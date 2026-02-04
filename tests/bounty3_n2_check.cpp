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

int main(int argc, char** argv) {
    std::string dir = (argc > 1) ? argv[1] : "bounty3_data";

    std::cout << "- N2 pair analysis -\n";
    std::cout << "dir: " << dir << "\n\n";

    auto cts = loadCts(dir + "/seed.ct");
    auto pk = loadPk(dir + "/pk.bin");

    // For each ciphertext, look for potential N2 pairs
    // N2 pairs have: different positions, opposite signs, and w2*g[b] = w1*g[a] - R*d

    for (size_t ct_idx = 1; ct_idx < cts.size(); ++ct_idx) {
        const Cipher& ct = cts[ct_idx];
        if (ct.L.size() != 1) continue;

        std::cout << "=== ct[" << ct_idx << "] ===\n";

        // Get all layer-0 edges
        std::vector<const Edge*> layer0_edges;
        for (const auto& e : ct.E) {
            if (e.layer_id == 0) {
                layer0_edges.push_back(&e);
            }
        }

        std::cout << "Layer-0 edges: " << layer0_edges.size() << "\n";

        // Check all pairs with opposite signs
        int opposite_pairs = 0;
        int zero_delta_pairs = 0;

        for (size_t i = 0; i < layer0_edges.size(); ++i) {
            for (size_t j = i + 1; j < layer0_edges.size(); ++j) {
                const Edge& e1 = *layer0_edges[i];
                const Edge& e2 = *layer0_edges[j];

                // Check if opposite signs
                if (e1.ch == e2.ch) continue;

                ++opposite_pairs;

                // Check if w1*g[a] == w2*g[b] (d = 0 case)
                Fp t1 = fp_mul(e1.w, pk.powg_B[e1.idx]);
                Fp t2 = fp_mul(e2.w, pk.powg_B[e2.idx]);

                if (t1.lo == t2.lo && t1.hi == t2.hi) {
                    std::cout << "  MATCH! Edges " << i << " and " << j << " have w1*g[a] = w2*g[b]\n";
                    std::cout << "    e1: idx=" << e1.idx << " ch=" << (int)e1.ch << " w={" << std::hex << e1.w.lo << "," << e1.w.hi << "}\n";
                    std::cout << "    e2: idx=" << e2.idx << " ch=" << (int)e2.ch << " w={" << std::hex << e2.w.lo << "," << e2.w.hi << "}\n" << std::dec;
                    ++zero_delta_pairs;
                }

                // Check if w1*g[a] + w2*g[b] gives a simple value (small number)
                Fp sum = fp_add(t1, t2);
                Fp diff = fp_sub(t1, t2);

                // Check if diff is small
                if (diff.hi == 0 && diff.lo < 1000000) {
                    std::cout << "  Small diff: edges " << i << "," << j << " -> diff = " << diff.lo << "\n";
                }
            }
        }

        std::cout << "Opposite-sign pairs: " << opposite_pairs << "\n";
        std::cout << "Zero-delta pairs: " << zero_delta_pairs << "\n\n";
    }

    // Additional check: look for edges where weight equals a power of generator
    std::cout << "=== Checking for special weight patterns ===\n";
    for (size_t ct_idx = 1; ct_idx < cts.size(); ++ct_idx) {
        const Cipher& ct = cts[ct_idx];
        if (ct.L.size() != 1) continue;

        for (const auto& e : ct.E) {
            if (e.layer_id != 0) continue;

            // Check if w equals any powg_B value
            for (int k = 0; k < pk.prm.B; ++k) {
                if (e.w.lo == pk.powg_B[k].lo && e.w.hi == pk.powg_B[k].hi) {
                    std::cout << "ct[" << ct_idx << "] edge at idx=" << e.idx
                              << " has w = g^" << k << "\n";
                }
            }

            // Check if w*g[idx] is a power of g
            Fp prod = fp_mul(e.w, pk.powg_B[e.idx]);
            for (int k = 0; k < pk.prm.B; ++k) {
                if (prod.lo == pk.powg_B[k].lo && prod.hi == pk.powg_B[k].hi) {
                    std::cout << "ct[" << ct_idx << "] edge at idx=" << e.idx
                              << " has w*g[idx] = g^" << k << "\n";
                }
            }
        }
    }

    return 0;
}
