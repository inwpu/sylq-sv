// CWE-1280: Access Control Check Implemented After Asset Is Accessed
//
// Vulnerability pattern:
//   A register file exposes a secret register value on a shared data bus
//   in the same cycle that the access-control check is performed.
//   Even if the check subsequently raises an error, the secret has already
//   been placed on the bus and is visible to any observer before the check
//   result is registered.
//
// Bug location: secret_reg is driven to data_out in the same always block
//               without first confirming access_granted.
//
// Security assertion (should be VIOLATED):
//   "Protected data may not appear on the output bus unless access is granted."
//   Formally: !(data_out_valid && !access_granted)
//
// Expected SylQ-SV result: ASSERTION VIOLATION FOUND
//   Counterexample: access_granted=0, data_out_valid=1
//
// Cross-validation with Yosys:
//   yosys -p "read_verilog -sv $file; hierarchy -check; proc; opt; stat"
//   Synthesis graph shows data_out_valid driven without access_granted guard,
//   confirming the structural access-ordering bug.

module cwe1280_access_check_after_access (
    input  logic        clk,
    input  logic        rst,
    input  logic        req_read,      // read request
    input  logic        access_granted,// result of access-control check (arrives late)
    input  logic [7:0]  secret_reg,    // protected register value
    output logic [7:0]  data_out,      // shared data bus
    output logic        data_out_valid,// bus-valid strobe
    output logic        access_error   // raised when access is denied
);

    always @(posedge clk) begin
        if (rst) begin
            data_out       <= 8'h00;
            data_out_valid <= 1'b0;
            access_error   <= 1'b0;
        end else begin
            // BUG (CWE-1280): secret data is placed on the bus before
            // confirming access_granted.  The check and the data appear in
            // the same cycle — the check is too late to prevent exposure.
            // Fix would be: gate both assignments on access_granted.
            if (req_read) begin
                data_out       <= secret_reg;  // BUG: no access_granted guard
                data_out_valid <= 1'b1;        // BUG: valid without grant check
            end else begin
                data_out       <= 8'h00;
                data_out_valid <= 1'b0;
            end

            // Access error: flag raised when read attempted without permission.
            // This check happens AFTER data is already driven to the bus.
            access_error <= req_read && !access_granted;

            // Security assertion: data bus must not be driven valid unless
            // access has been explicitly granted.
            // This assertion will be VIOLATED because data_out_valid=1 is
            // reachable when access_granted=0 (req_read=1, access_granted=0).
            assert (!(data_out_valid && !access_granted));
        end
    end

endmodule
