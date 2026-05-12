// or1200 Bug-23: wb_pc corrupted when exception fires in a delay slot.
//
// or1200_except.v exception handler:
//   BUGGY:   epcr  <= ex_dslot ? wb_pc : ex_pc;
//            wb_pc <= ex_pc;   ← overwrites branch PC with delay-slot PC!
//
// A subsequent delay-slot exception then stores the wrong PC into epcr
// because wb_pc now holds ex_pc instead of the original branch PC.
//
// Property (2-cycle): the branch PC (wb_pc before the exception) must
// be preserved after a delay-slot exception fires.  Violated by Bug-23.

module or1200_5_epcr_delay_slot_bug23 (
    input  logic        clk,
    input  logic        rst,
    input  logic        except_fire,
    input  logic        ex_dslot,
    input  logic [31:0] ex_pc,
    output logic [31:0] epcr,
    output logic [31:0] wb_pc
);
    // -- simplified pipeline: wb_pc tracks the branch PC ----------------
    logic [31:0] wb_pc_before;   // wb_pc value captured one cycle before

    always_ff @(posedge clk) begin
        if (rst) begin
            epcr        <= 32'h0;
            wb_pc       <= 32'h0;
            wb_pc_before <= 32'h0;
        end else begin
            wb_pc_before <= wb_pc;          // remember last cycle's branch PC
            if (except_fire) begin
                epcr  <= ex_dslot ? wb_pc : ex_pc;
                wb_pc <= ex_pc;             // Bug-23: clobbers the branch PC
            end
        end
    end

    // Invariant: after a delay-slot exception the wb_pc should equal
    // the branch PC it held *before* the exception (wb_pc_before),
    // not the delay-slot PC (ex_pc).  Bug-23 breaks this.
    logic fire_dslot_d;
    always_ff @(posedge clk)
        fire_dslot_d <= !rst & except_fire & ex_dslot;

    // One cycle after a delay-slot exception:
    //   wb_pc must equal wb_pc_before (the preserved branch PC).
    // Bug-23 makes wb_pc == ex_pc instead.
    assert (!(fire_dslot_d & (wb_pc != wb_pc_before)));

endmodule
