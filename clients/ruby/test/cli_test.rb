# frozen_string_literal: true

require "test_helper"
require "stringio"
require "tempfile"

class CLITest < Minitest::Test
  def setup
    @server = FakeServer.new
    @out = StringIO.new
    @err = StringIO.new
  end

  def teardown
    @server.stop
  end

  def run_cli(*args, stdin: "")
    PiiScan::CLI.new(stdin: StringIO.new(stdin), stdout: @out, stderr: @err).run(["--url", @server.url, *args])
  end

  def test_fail_flag_exits_1_when_findings
    @server.respond(200, SCAN_OK)
    assert_equal 1, run_cli("--fail", "-", stdin: "card 4111 1111 1111 1111")
    assert_includes @out.string, "-:1:6\tcredit_card\thigh\t**** **** **** 1111"
    assert_includes @err.string, "2 finding(s)"
  end

  def test_no_findings_exits_0_even_with_fail
    @server.respond(200, EMPTY)
    assert_equal 0, run_cli("--fail", "-", stdin: "hello")
  end

  def test_findings_without_fail_exit_0
    @server.respond(200, SCAN_OK)
    assert_equal 0, run_cli("-", stdin: "x")
  end

  def test_types_filter_and_json
    @server.respond(200, SCAN_OK)
    Tempfile.create(["pii", ".txt"]) do |f|
      f.write("x")
      f.flush
      assert_equal 0, run_cli("--json", "--types", "email", f.path)
      data = JSON.parse(@out.string)
      assert_equal ["email"], data[f.path]["findings"].map { |h| h["type"] }
    end
  end

  def test_unknown_type_and_missing_args
    assert_equal 2, run_cli("--types", "passport", "-")
    assert_equal 2, run_cli
  end

  def test_server_down_exits_2
    port = TCPServer.open("127.0.0.1", 0) { |s| s.addr[1] }
    code = PiiScan::CLI.new(stdin: StringIO.new("x"), stdout: @out, stderr: @err).run(["--url", "http://127.0.0.1:#{port}", "-"])
    assert_equal 2, code
    assert_includes @err.string, "cannot reach pii-scan"
  end
end
