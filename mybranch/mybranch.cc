#include "mybranch.h"
#include "iostream"
#include "instruction.h"

// ====================================================================
// Initialization
// ====================================================================

void mybranch::initialize_branch_predictor() {
    ghr = 0;
    for (auto& entry : gshare_table) {
        entry = 1; // Start weakly taken
    }
    for (auto& entry : bimodal_table) {
        entry = 1; // Start weakly taken
    }
    for (auto& entry : selector_table) {
        entry = 1; // Start with weak Bimodal preference
    }
    for (auto& set : loop_table) {
        for (int w = 0; w < (int)LOOP_WAYS; w++) {
            auto& entry = set[w];
            entry.valid        = false;
            entry.tag          = 0;
            entry.current_iter = 0;
            entry.target_iter  = 0;
            entry.confidence   = 0;
            entry.lru          = w; // TRUE LRU: Initialize to distinct priorities (0 to LOOP_WAYS-1)
            entry.loop_dir     = false;
        }
    }
}

// ====================================================================
// LRU Helpers
// ====================================================================

void mybranch::update_utility(int set, int way) {
    uint8_t current_lru = loop_table[set][way].lru;
    for (int w = 0; w < (int)LOOP_WAYS; w++) {
        // Only decrement elements that were strictly more recent than the current entry's old position
        if (loop_table[set][w].lru > current_lru) {
            loop_table[set][w].lru--;
        }
    }
    loop_table[set][way].lru = LOOP_WAYS - 1; // Elevate to MRU
}

int mybranch::get_victim_way(int set) {
    // 1. Always prefer invalid entries first
    for (int w = 0; w < (int)LOOP_WAYS; w++) {
        if (!loop_table[set][w].valid) {
            return w;
        }
    }

    // 2. If all entries are valid, find the Least Recently Used (LRU) entry (lru == 0)
    for (int w = 0; w < (int)LOOP_WAYS; w++) {
        if (loop_table[set][w].lru == 0) {
            return w;
        }
    }
    return 0; // Fallback
}

// ====================================================================
// Loop Predictor Internal Logic
// ====================================================================
bool mybranch::get_loop_prediction(uint64_t ip, bool &predicted_dir,
                                   uint32_t &out_iter, uint32_t &out_target)
{
    out_iter = out_target = 0;
    auto [set, tag] = loop_index(ip); // Get Index and Tag 

    for (int w = 0; w < (int)LOOP_WAYS; w++) {
        auto& entry = loop_table[set][w];

        if (!entry.valid || entry.tag != tag)
            continue;

        // Require sufficient confidence before using predictor
        if (entry.confidence < MAX_CONFIDENCE)
            return false;

        // Loop Iteration
        out_iter   = entry.current_iter;
        out_target = entry.target_iter;

        predicted_dir =
            (entry.current_iter == entry.target_iter)
                ? !entry.loop_dir
                :  entry.loop_dir;

        return true;
    }

    return false;
}

void mybranch::update_loop_predictor(uint64_t ip, bool actual_dir)
{
    

    auto [set, tag] = loop_index(ip); // Get Index and Tag 

#if DEBUG_MODE
    std::cout << "[LOOP UPDATE] IP: 0x"
              << std::hex << ip << std::dec
              << " Set: " << set
              << " Tag: " << tag
              << " Dir: " << actual_dir
              << std::endl;
#endif

    // ============================================================
    // Lookup existing entry
    // ============================================================

    for (int w = 0; w < (int)LOOP_WAYS; w++) {

        auto& entry = loop_table[set][w];

        if (!entry.valid || entry.tag != tag)
            continue;

        update_utility(set, w); // TRUE LRU: Hit promotion update

        // ========================================================
        // Still inside loop
        // ========================================================

        if (actual_dir == entry.loop_dir) {

            entry.current_iter++;

#if DEBUG_MODE
            std::cout << "  -> [ITER] "
                      << entry.current_iter
                      << "/" << entry.target_iter
                      << std::endl;
#endif
        }

        // ========================================================
        // Loop exit observed
        // ========================================================

        else {

#if DEBUG_MODE
            std::cout << "  -> [EXIT] Iteration "
                      << entry.current_iter;
#endif

            // ----------------------------------------------------
            // Correct trip count
            // ----------------------------------------------------

            if (entry.target_iter != 0 &&
                entry.current_iter == entry.target_iter)
            {
                if (entry.confidence < MAX_CONFIDENCE)
                    entry.confidence++;

#if DEBUG_MODE
                std::cout << " | MATCH"
                          << " Conf="
                          << (int)entry.confidence
                          << std::endl;
#endif
            }

            // ----------------------------------------------------
            // Mismatch
            // ----------------------------------------------------

            else {

#if DEBUG_MODE
                std::cout << " | MISMATCH"
                          << " OldTarget="
                          << entry.target_iter
                          << " New="
                          << entry.current_iter;
#endif

                // Gradual confidence decay
                if (entry.confidence > 0) {
                    entry.confidence--;
                }

                // Relearn target immediately
                entry.target_iter = entry.current_iter;

#if DEBUG_MODE
                std::cout << " Conf="
                          << (int)entry.confidence
                          << std::endl;
#endif

                // Tiny loops not worth tracking
                if (entry.target_iter < 3) {

                    entry.valid = false;

#if DEBUG_MODE
                    std::cout << "  -> [INVALIDATE] Tiny loop"
                              << std::endl;
#endif
                    return;
                }
            }

            // Restart iteration tracking
            entry.current_iter = 1;
        }

        return;
    }

    // ============================================================
    // Miss handling
    // ============================================================
    int victim = get_victim_way(set);
    auto& entry = loop_table[set][victim];

#if DEBUG_MODE
    if (entry.valid) {
        std::cout << "  -> [MISS] Evicting way " << victim 
                  << " (LRU Rank: " << (int)entry.lru << ")" 
                  << std::endl;
    } else {
        std::cout << "  -> [MISS] Allocating empty way " << victim << std::endl;
    }
#endif

    entry.valid        = true;
    entry.tag          = tag;
    entry.loop_dir     = actual_dir;
    entry.current_iter = 1;
    entry.target_iter  = 0;
    entry.confidence   = 0;
    
    update_utility(set, victim); // TRUE LRU: Update LRU status for the newly allocated way
}

// ====================================================================
// ChampSim Global Interface Hooks
// ====================================================================

std::size_t mybranch::gs_table_hash(champsim::address ip, uint64_t ghr_hist)
{
    uint64_t raw = ip.to<uint64_t>();
    uint64_t hash = raw ^ (raw >> 3) ^ (raw >> 7) ^ ghr_hist;
    return hash & (GSHARE_ENTRIES - 1);
}

bool mybranch::predict_branch(champsim::address ip) {
    uint64_t raw_ip = ip.to<uint64_t>();
    bool loop_prediction = false;

    last_loop_confident = get_loop_prediction(raw_ip, loop_prediction, last_loop_iter, last_loop_target);
    last_loop_prediction = loop_prediction;

    if (last_loop_confident) {
        return loop_prediction;
    }

    uint64_t bimodal_idx = raw_ip & (GSHARE_ENTRIES - 1);
    uint64_t gshare_idx = gs_table_hash(ip, ghr);

    bool gs_pred = (gshare_table[gshare_idx] >= 2);
    bool bi_pred = (bimodal_table[bimodal_idx] >= 2);

    bool use_gs = (selector_table[gshare_idx] >= 2);
    return use_gs ? gs_pred : bi_pred;
}

void mybranch::last_branch_result(champsim::address ip, champsim::address branch_target,
                                  bool taken, uint8_t branch_type)
{
    uint64_t raw_ip = ip.to<uint64_t>();
    bool was_loop_confident = last_loop_confident;

    if (branch_type == BRANCH_CONDITIONAL) {
        update_loop_predictor(raw_ip, taken);
    }

    bool suppress_ghr = was_loop_confident && (last_loop_prediction == taken);

    if (!suppress_ghr) {
        uint64_t bimodal_idx = raw_ip & (GSHARE_ENTRIES - 1);
        uint64_t gshare_idx = gs_table_hash(ip, ghr);

        bool gs_pred = (gshare_table[gshare_idx] >= 2);
        bool bi_pred = (bimodal_table[bimodal_idx] >= 2);

        if (gs_pred != bi_pred) {
            if (gs_pred == taken && selector_table[gshare_idx] < 3) {
                selector_table[gshare_idx]++;
            } else if (bi_pred == taken && selector_table[gshare_idx] > 0) {
                selector_table[gshare_idx]--;
            }
        }

        if (taken && bimodal_table[bimodal_idx] < 3) bimodal_table[bimodal_idx]++;
        else if (!taken && bimodal_table[bimodal_idx] > 0) bimodal_table[bimodal_idx]--;

        if (taken && gshare_table[gshare_idx] < 3) gshare_table[gshare_idx]++;
        else if (!taken && gshare_table[gshare_idx] > 0) gshare_table[gshare_idx]--;

        ghr = ((ghr << 1) | taken) & ((1ULL << GHR_LENGTH) - 1);
    }
}