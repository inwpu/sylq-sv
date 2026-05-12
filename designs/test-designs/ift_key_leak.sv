// IFT test design: secret key directly drives output (explicit flow)
// Expected: taint flows from secret_key to data_out
module ift_key_leak (
    input  logic        clk,
    input  logic        rst,
    input  logic [7:0]  secret_key,   // taint source
    input  logic [7:0]  public_data,
    input  logic        sel,
    output logic [7:0]  data_out      // taint sink
);
    always_ff @(posedge clk or posedge rst) begin
        if (rst)
            data_out <= 8'b0;
        else if (sel)
            data_out <= secret_key;   // direct key leak
        else
            data_out <= public_data;
    end
endmodule
