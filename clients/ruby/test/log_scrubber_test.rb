# frozen_string_literal: true

require "test_helper"
require_relative "../examples/log_scrubber"

class LogScrubberTest < Minitest::Test
  def setup
    @server = FakeServer.new
    @fmt = PiiScrubbingFormatter.new(client: PiiScan::Client.new(base_url: @server.url, retries: 0))
  end

  def teardown
    @server.stop
  end

  def test_replaces_findings_with_masked_form
    line = "ip 10.20.30.40 card 4111 1111 1111 1111 done"
    @server.respond(200, {
      "findings" => [
        { "line" => 1, "col" => 4, "start" => 3, "end" => 14, "type" => "ipv4", "masked" => "10.20.30.*", "confidence" => "medium" },
        { "line" => 1, "col" => 21, "start" => 20, "end" => 39, "type" => "credit_card", "masked" => "**** **** **** 1111", "confidence" => "high" }
      ],
      "by_type" => {}, "took_ms" => 0
    })
    assert_equal "ip 10.20.30.* card **** **** **** 1111 done", @fmt.scrub(line)
  end

  def test_fails_closed_when_scanner_down
    @server.respond(500, "x")
    assert_equal "[log line withheld: pii-scan unavailable]", @fmt.scrub("dana@example.com")
  end
end
