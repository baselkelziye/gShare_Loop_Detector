#ifndef MY_BRANCH_H
#define MY_BRANCH_H

#include <array>
#include <cstdint>
#include <algorithm>

#include "address.h"
#include "modules.h"
#include <bit>


// --- Configurations ---
constexpr std::size_t LOOP_SETS    = 64;
constexpr std::size_t LOOP_WAYS    = 4;
constexpr int TAG_BITS = 12;
constexpr uint8_t     MAX_CONFIDENCE = 3;
constexpr std::size_t GHR_LENGTH   = 14;
constexpr std::size_t GSHARE_ENTRIES = 16384;
constexpr std::size_t PHR_LENGTH = 16;
constexpr int LOOP_SET_BITS = []() constexpr {
    int bits = 0; std::size_t n = LOOP_SETS;
    while (n > 1) { n >>= 1; ++bits; }
    return bits;
}();
static_assert((1u << LOOP_SET_BITS) == LOOP_SETS, "LOOP_SETS must be a power of 2");

#define DEBUG_MODE 0 // Set to 0 to disable all prints for performance
// --- Data Structures ---
struct LoopEntry {
    uint64_t tag          = 0;
    uint16_t current_iter = 0;
    uint16_t target_iter  = 0;
    uint8_t  confidence   = 0;
    uint8_t  lru          = 0;
    bool     loop_dir     = false;
    bool     valid        = false;
};

// --- Module Class ---
class mybranch : champsim::modules::branch_predictor
{
    // Predictor State
    std::array<std::array<LoopEntry, LOOP_WAYS>, LOOP_SETS> loop_table;
    std::array<uint8_t, GSHARE_ENTRIES> gshare_table;
    uint64_t ghr = 0;
    uint64_t phr = 0;
    // Cached prediction state (avoids double call between predict and update)
    bool last_loop_confident  = false;
    bool last_loop_prediction = false;
    uint32_t last_loop_iter   = 0;   // current_iter at prediction time
    uint32_t last_loop_target = 0;   // target_iter  at prediction time
    uint64_t aging_interval_counter = 0;
    uint32_t next_set_to_age = 0;
    // Inside mybranch.h class members
    std::array<uint8_t, GSHARE_ENTRIES> bimodal_table; 
    // Change this class member in mybranch.h
    std::array<uint8_t, GSHARE_ENTRIES> selector_table; // 0,1: Bimodal | 2,3: Gshare
    std::array<bool, GSHARE_ENTRIES> last_winner_is_gs; // true: Gshare won last, false: Bimodal won last

    // Internal Helpers
    bool get_loop_prediction(uint64_t ip, bool &predicted_dir,
                                        uint32_t &out_iter, uint32_t &out_target);
    void update_loop_predictor(uint64_t ip, bool actual_dir);
    void update_utility(int set, int way); 
    int  get_victim_way(int set);
    std::size_t gs_table_hash(champsim::address ip, uint64_t history);

static std::pair<int, uint64_t> loop_index(uint64_t ip)
{
    int      set = static_cast<int>(
                    (ip ^ (ip >> 2) ^ (ip >> (LOOP_SET_BITS - 1)))
                    & (LOOP_SETS - 1));
    uint64_t tag = (ip >> LOOP_SET_BITS) & ((1ULL << TAG_BITS) - 1);

    return {set, tag};
}

public:
    // Inherit the ChampSim constructor
    using branch_predictor::branch_predictor;

    // Interface Hooks
    void initialize_branch_predictor();
    bool predict_branch(champsim::address ip);
    void last_branch_result(champsim::address ip, champsim::address branch_target, bool taken, uint8_t branch_type);
};

#endif // MY_BRANCH_H