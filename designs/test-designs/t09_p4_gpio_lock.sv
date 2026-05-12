// T-09 Benchmark: Hack@DAC 2018 — Property p4
// Module: apb_gpio (simplified)
// Bug: CWE-1207 — GPIO lock register can be freely written via APB interface
// Property: ~((PWDATA == 32'h1234_5678) && (s_apb_addr == 5'b10010) && (r_gpio_lock == 32'h1234_5678))
//
// Expected SylQ-SV result: VIOLATION FOUND
//   When PWDATA = 0x12345678, addr = REG_GPIOLOCK, r_gpio_lock = 0x12345678 already set.
//   The lock value is freely writable (no protection), so this state is reachable.
//
// From hackatdac18-2018-soc/ips/apb/apb_gpio/apb_gpio.sv
// Line 325: r_gpio_lock <= PWDATA;   (no guard — anyone can write the lock!)

`default_nettype none

module t09_p4_gpio_lock (
    input  logic        HCLK,
    input  logic        HRESETn,
    input  logic [4:0]  s_apb_addr,   // PADDR[6:2] decoded
    input  logic [31:0] PWDATA,
    input  logic        PSEL,
    input  logic        PENABLE,
    input  logic        PWRITE
);
    logic [31:0] r_gpio_lock;

    always_ff @(posedge HCLK or negedge HRESETn) begin
        if (!HRESETn) begin
            r_gpio_lock <= 32'h0;
        end else begin
            if (PSEL && PENABLE && PWRITE) begin
                if (s_apb_addr == 5'b10010)
                    r_gpio_lock <= PWDATA;  // BUG: no protection — lock writable by anyone
            end
        end
    end

    // HACKDAC_p4: the lock register must never be overwritten with the magic value.
    // Encoded as: whenever the magic write occurs AND lock already holds the value → violation.
    // This is an immediate assertion on the CURRENT state (post-cycle symbolic state via |->).
    assert property (@(posedge HCLK) PSEL |->
        ~((PWDATA == 32'h1234_5678) && (s_apb_addr == 5'b10010) && (r_gpio_lock == 32'h1234_5678)));

endmodule
