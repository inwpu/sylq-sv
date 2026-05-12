// or1200 SPR privilege bypass via sp_attack_enable[0].
//
// or1200_sprs.v line ~275:
//   spr_cs = ex_spr_write & (sr_SM | sp_attack_enable[0] | group7)
//
// The bug: sp_attack_enable[0] (a software-writable register) can
// enable SPR writes in user mode (SR_SM=0), bypassing the privilege
// check.  An attacker who controls sp_reg6 can gain supervisor-level
// SPR write access from user mode.
//
// Security property: SPR writes to non-debug groups must require
// supervisor mode (SR_SM=1), regardless of attack_enable.

module or1200_2_spr_privilege_bypass (
    input  logic        sr_sm,          // SR[SM]: 1 = supervisor mode
    input  logic        attack_enable,  // sp_attack_enable[0]
    input  logic        ex_spr_write,   // SPR write request from EX stage
    input  logic        group7,         // spr_addr targets debug group (always allowed)
    output logic        spr_allowed     // write is permitted
);
    // Buggy SPR permission logic (simplified from or1200_sprs.v)
    assign spr_allowed = ex_spr_write & (sr_sm | attack_enable | group7);

    // Security assertion: user-mode writes to non-group-7 SPRs must be blocked.
    // Violated when: ex_spr_write=1, sr_sm=0, group7=0, attack_enable=1
    assert (!(spr_allowed & !sr_sm & !group7));

endmodule
