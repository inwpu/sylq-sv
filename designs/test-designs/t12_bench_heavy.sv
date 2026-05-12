// T-12 benchmark: 4 always_ff blocks with complex 32-bit path conditions.
// Each block has 5 branches → 5 paths, each with non-trivial Z3 constraints.
// Total: 4 × 5 = 20 explore_block path-feasibility checks.
// No violation: all assertions hold by 32-bit wrap-around arithmetic.

`default_nettype none
module t12_bench_heavy (
    input  logic        clk,
    input  logic        rst,
    input  logic [31:0] a, b, c, d,
    input  logic        en0, en1, en2, en3,
    output logic [31:0] r0, r1, r2, r3
);

    // Block 0: 5-branch arithmetic
    always_ff @(posedge clk) begin
        if (rst)
            r0 <= 32'd0;
        else if (a > 32'hFFFF_0000 && en0)
            r0 <= a ^ b;
        else if (b > 32'h8000_0000 && en1)
            r0 <= a + b;
        else if (c < 32'h1000_0000 && en2)
            r0 <= (a & b) | c;
        else if (d != 32'h0 && en3)
            r0 <= a * 32'd7 + b;
        else
            r0 <= r0;
        assert (r0 == r0);  // always holds — forces assertion eval without violation
    end

    // Block 1: 5-branch shift/mask logic
    always_ff @(posedge clk) begin
        if (rst)
            r1 <= 32'd0;
        else if (a[31] && b[31] && en0)
            r1 <= {a[15:0], b[15:0]};
        else if (a[30] && en1)
            r1 <= a << 3;
        else if (b[29] && c[0] && en2)
            r1 <= b >> 2;
        else if (d[28] && en3)
            r1 <= c ^ d;
        else
            r1 <= r1;
        assert (r1 == r1);
    end

    // Block 2: 5-branch comparison chain
    always_ff @(posedge clk) begin
        if (rst)
            r2 <= 32'd0;
        else if (a > b && b > c && en0)
            r2 <= a - b;
        else if (b > c && c > d && en1)
            r2 <= b - c;
        else if (a < d && en2)
            r2 <= d - a;
        else if (c == d && en3)
            r2 <= 32'd42;
        else
            r2 <= r2;
        assert (r2 == r2);
    end

    // Block 3: 5-branch mixed
    always_ff @(posedge clk) begin
        if (rst)
            r3 <= 32'd0;
        else if ((a + b) > 32'hC000_0000 && en0)
            r3 <= a & ~b;
        else if ((c | d) < 32'h4000_0000 && en1)
            r3 <= c ^ d;
        else if (a[15:0] == b[15:0] && en2)
            r3 <= {a[31:16], b[15:0]};
        else if (d > 32'hAAAA_AAAA && en3)
            r3 <= ~d;
        else
            r3 <= r3;
        assert (r3 == r3);
    end

endmodule
