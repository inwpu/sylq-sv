// Test for T-01: multi-cycle register state propagation
//
// The ONLY violation requires a 2-cycle trace:
//   Cycle 1: inc=1  =>  reg becomes 8'hAB
//   Cycle 2: reg==8'hAB AND fire=1  =>  assert fires
//
// reg is initialised to 8'h00.  The assertion !(reg==8'hAB && fire) is:
//   - Cycle 1: reg==8'h00 at start of clock edge (initialised), so !(0==0xAB && ...)
//              => always true in cycle 1 regardless of fire.
//   - Cycle 2: reg==8'hAB only if cycle-1 path had inc=1.
//
// BUG (T-01 before fix):  advance step picks only the FIRST cycle-1 merged
//   path.  If that path has reg=8'h00 (inc=0 branch), cycle 2 is seeded with
//   reg=8'h00 and the solver never reaches !(8'h00==8'hAB && ...) — MISS.
//
// AFTER FIX: cycle 2 is seeded with
//   reg = ITE(inc_c1==1, 8'hAB, 8'h00)
//   and the assertion fires when inc_c1=1, fire_c2=1.
//
// Expected result (2-cycle run, AFTER fix):
//   ASSERTION VIOLATION FOUND
//   Counterexample must include fire=1 in the violating path.

`default_nettype none

module multi_cycle_state (
    input  logic       clk,
    input  logic       inc,   // if 1, load 8'hAB into reg
    input  logic       fire   // if 1 and reg==8'hAB, assertion fires
);
    // Initialise reg to 8'h00 so cycle-1 reads 8'h00, not a fresh symbol.
    logic [7:0] reg_val = 8'h00;

    always @(posedge clk) begin
        // Assertion is checked against reg_val BEFORE the NBA update.
        // In cycle 1: reg_val == 8'h00 (initial), so !(8'h00==8'hAB && ...) is tautology.
        // In cycle 2: reg_val carries the cycle-1 result; can be 8'hAB if inc was 1.
        assert (!(reg_val == 8'hAB && fire == 1'b1));

        if (inc)
            reg_val <= 8'hAB;
        else
            reg_val <= 8'h00;
    end

endmodule
