// Detailed edge analysis looking for algebraic relationships that reveal R
#include <pvac/pvac.hpp>

#include <cstdint>
#include <string>
#include <vector>
#include <iostream>
#include <fstream>
#include <iomanip>
#include <map>

using namespace pvac;

namespace Magic {
    constexpr uint32_t CT  = 0x66699666;
    constexpr uint32_t PK  = 0x06660666;
    constexpr uint32_t VER = 1;
}

namespace io {
    uint32_t get32(std::istream& i) {
        uint32_t x = 0; i.read(reinterpret_cast<char*>(&x), 4); return x;
    }
    uint64_t get64(std::istream& i) {
        uint64_t x = 0; i.read(reinterpret_cast<char*>(&x), 8); return x;
    }
    BitVec getBv(std::istream& i) {
        auto b = BitVec::make((int)get32(i));
        for (size_t j = 0; j < (b.nbits + 63) / 64; ++j) b.w[j] = get64(i);
        return b;
    }
    Fp getFp(std::istream& i) { return { get64(i), get64(i) }; }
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
        e.ch = i.get(); i.get();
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
        throw std::runtime_error("bad ct");
    std::vector<Cipher> cts(io::get64(i));
    for (auto& c : cts) c = ser::getCipher(i);
    return cts;
}

PubKey loadPk(const std::string& path) {
    std::ifstream i(path, std::ios::binary);
    if (!i || io::get32(i) != Magic::PK || io::get32(i) != Magic::VER)
        throw std::runtime_error("bad pk");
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

// Search for edge pairs/triplets with zero sum (would indicate delta=0 or special relationship)
void search_zero_sums(const PubKey& pk, const Cipher& ct, size_t ct_idx) {
    std::cout << "\n=== CT[" << ct_idx << "] Zero Sum Search ===\n";

    std::vector<const Edge*> edges;
    for (const auto& e : ct.E) {
        if (e.layer_id == 0) edges.push_back(&e);
    }

    std::cout << "Layer 0 edges: " << edges.size() << "\n";

    // Check pairs
    int zero_pairs = 0;
    for (size_t i = 0; i < edges.size(); i++) {
        for (size_t j = i + 1; j < edges.size(); j++) {
            // Compute: sign_i * w_i * g[idx_i] + sign_j * w_j * g[idx_j]
            Fp t1 = fp_mul(edges[i]->w, pk.powg_B[edges[i]->idx]);
            Fp t2 = fp_mul(edges[j]->w, pk.powg_B[edges[j]->idx]);

            int s1 = (edges[i]->ch == SGN_P) ? 1 : -1;
            int s2 = (edges[j]->ch == SGN_P) ? 1 : -1;

            Fp sum;
            if (s1 > 0 && s2 > 0) sum = fp_add(t1, t2);
            else if (s1 > 0 && s2 < 0) sum = fp_sub(t1, t2);
            else if (s1 < 0 && s2 > 0) sum = fp_sub(t2, t1);
            else sum = fp_neg(fp_add(t1, t2));

            if (sum.lo == 0 && sum.hi == 0) {
                std::cout << "  Found zero-sum pair! edges " << i << "," << j << "\n";
                zero_pairs++;
            }
        }
    }
    std::cout << "Zero-sum pairs: " << zero_pairs << "\n";

    // Check triplets
    int zero_triplets = 0;
    for (size_t i = 0; i < edges.size(); i++) {
        for (size_t j = i + 1; j < edges.size(); j++) {
            for (size_t k = j + 1; k < edges.size(); k++) {
                Fp t1 = fp_mul(edges[i]->w, pk.powg_B[edges[i]->idx]);
                Fp t2 = fp_mul(edges[j]->w, pk.powg_B[edges[j]->idx]);
                Fp t3 = fp_mul(edges[k]->w, pk.powg_B[edges[k]->idx]);

                int s1 = (edges[i]->ch == SGN_P) ? 1 : -1;
                int s2 = (edges[j]->ch == SGN_P) ? 1 : -1;
                int s3 = (edges[k]->ch == SGN_P) ? 1 : -1;

                // Try all sign combinations
                Fp sum = fp_from_u64(0);
                if (s1 > 0) sum = fp_add(sum, t1); else sum = fp_sub(sum, t1);
                if (s2 > 0) sum = fp_add(sum, t2); else sum = fp_sub(sum, t2);
                if (s3 > 0) sum = fp_add(sum, t3); else sum = fp_sub(sum, t3);

                if (sum.lo == 0 && sum.hi == 0) {
                    std::cout << "  Found zero-sum triplet! edges " << i << "," << j << "," << k << "\n";
                    zero_triplets++;
                }
            }
        }
    }
    std::cout << "Zero-sum triplets: " << zero_triplets << "\n";
}

// Check for weight ratios that equal powers of g
void search_g_ratios(const PubKey& pk, const Cipher& ct, size_t ct_idx) {
    std::cout << "\n=== CT[" << ct_idx << "] G-power Ratio Search ===\n";

    std::vector<const Edge*> edges;
    for (const auto& e : ct.E) {
        if (e.layer_id == 0) edges.push_back(&e);
    }

    int matches = 0;
    for (size_t i = 0; i < edges.size(); i++) {
        for (size_t j = i + 1; j < edges.size(); j++) {
            // Check if w_i / w_j = g^k for some k
            Fp ratio = fp_mul(edges[i]->w, fp_inv(edges[j]->w));

            // Check against all g^k
            for (int k = 0; k < pk.prm.B; k++) {
                if (ratio.lo == pk.powg_B[k].lo && ratio.hi == pk.powg_B[k].hi) {
                    std::cout << "  Edges " << i << "," << j
                              << " have ratio g^" << k << "\n";
                    matches++;
                }
            }
        }
    }
    std::cout << "G-power ratio matches: " << matches << "\n";
}

// Compute discrete log in the g^B subgroup if possible
int dlog_mod_B(const PubKey& pk, const Fp& x) {
    for (int k = 0; k < pk.prm.B; k++) {
        if (x.lo == pk.powg_B[k].lo && x.hi == pk.powg_B[k].hi) {
            return k;
        }
    }
    return -1;  // Not found
}

// Analyze edge weights modulo g^B subgroup
void analyze_dlog_structure(const PubKey& pk, const Cipher& ct, size_t ct_idx) {
    std::cout << "\n=== CT[" << ct_idx << "] Discrete Log Analysis ===\n";

    for (const auto& e : ct.E) {
        if (e.layer_id != 0) continue;

        // Check if w is in the g^B subgroup
        int dlog = dlog_mod_B(pk, e.w);
        if (dlog >= 0) {
            std::cout << "  Edge idx=" << e.idx << " w is g^" << dlog << " (in subgroup!)\n";
        }
    }
}

// Print edge details
void print_edges(const PubKey& pk, const Cipher& ct, size_t ct_idx) {
    std::cout << "\n=== CT[" << ct_idx << "] Edge Details ===\n";

    for (size_t i = 0; i < ct.E.size(); i++) {
        const auto& e = ct.E[i];
        if (e.layer_id != 0) continue;

        std::cout << "  E[" << std::setw(2) << i << "] idx=" << std::setw(3) << e.idx
                  << " sign=" << (e.ch == SGN_P ? "+" : "-")
                  << " w={" << std::hex << std::setw(16) << std::setfill('0') << e.w.lo
                  << "," << std::setw(16) << e.w.hi << "}" << std::dec << std::setfill(' ')
                  << " sigma_popcnt=" << e.s.popcnt()
                  << "\n";
    }
}

int main(int argc, char** argv) {
    std::string dir = (argc > 1) ? argv[1] : "bounty3_data";

    std::cout << "=== Detailed Edge Analysis ===\n";

    auto cts = loadCts(dir + "/seed.ct");
    auto pk = loadPk(dir + "/pk.bin");

    std::cout << "B = " << pk.prm.B << "\n";

    // Analyze first content ciphertext in detail
    print_edges(pk, cts[1], 1);
    search_zero_sums(pk, cts[1], 1);
    search_g_ratios(pk, cts[1], 1);
    analyze_dlog_structure(pk, cts[1], 1);

    return 0;
}
