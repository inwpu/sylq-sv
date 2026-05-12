// or1200 IFT: sp_attack_enable taints spr_allowed (privilege bypass).
//
// sp_attack_enable is a software-writable register (sp_reg6 in
// or1200_sprs.v) that gates SPR write access:
//   spr_cs = ex_spr_write & (sr_SM | attack_enable | group7)
//
// Taint analysis shows attack_enable reaches spr_allowed, revealing
// the privilege-bypass information flow introduced by the bug.
//
// IFT run:
//   --taint-source or1200_4_ift_attack_enable.attack_enable
//   --taint-sink   or1200_4_ift_attack_enable.spr_allowed

module or1200_4_ift_attack_enable (
    input  logic clk,
    input  logic rst,
    input  logic sr_sm,
    input  logic attack_enable,   // taint source: sp_attack_enable[0]
    input  logic ex_spr_write,
    input  logic group7,
    output logic spr_allowed      // taint sink
);
    // Registered form of the buggy SPR permission gate (or1200_sprs.v ~line 275)
    always_ff @(posedge clk) begin
        if (rst)
            spr_allowed <= 1'b0;
        else
            spr_allowed <= ex_spr_write & (sr_sm | attack_enable | group7);
    end

endmodule
