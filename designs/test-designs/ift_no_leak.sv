// IFT test design: secret key is masked before output (no flow)
// Expected: NO taint flow from secret_key to data_out
module ift_no_leak (
    input  logic        clk,
    input  logic        rst,
    input  logic [7:0]  secret_key,
    input  logic [7:0]  mask,
    output logic [7:0]  data_out      // sink
);
    always_ff @(posedge clk or posedge rst) begin
        if (rst)
            data_out <= 8'b0;
        else
            data_out <= mask;         // only mask, no key
    end
endmodule
