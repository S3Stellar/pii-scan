# frozen_string_literal: true

require "test_helper"
require "stringio"

# Runs against a real pii-scan server only when PII_SCAN_URL is set, e.g.
#   go run ./cmd/pii-scan serve &  PII_SCAN_URL=http://localhost:8080 rake test
class IntegrationTest < Minitest::Test
  def setup
    skip "set PII_SCAN_URL to run against a real pii-scan server" unless ENV["PII_SCAN_URL"]
    @client = PiiScan::Client.new(base_url: ENV.fetch("PII_SCAN_URL"))
  end

  def test_real_server_detects_and_masks
    assert @client.healthy?
    text = "pay 4111 1111 1111 1111\nIBAN GB82 WEST 1234 5698 7654 32\nteudat zehut 123456782\nordinary line"
    result = @client.scan(text)
    assert_equal %w[credit_card iban israeli_id], result.findings.map(&:type)
    assert result.high_risk?
    refute(result.findings.any? { |f| f.masked.include?("4111 1111 1111 1111") })
  end

  def test_real_server_filters_and_streams
    assert_equal ["email"], @client.scan("a@b.io 4111111111111111", types: ["email"]).findings.map(&:type)
    assert_equal 1, @client.scan_io(StringIO.new("x\ny\n123-45-6789\n")).count(:us_ssn)
    # Over the server's 10 MB cap: a 413, or a reset if the server closes first.
    assert_raises(PiiScan::Error) { @client.scan("x" * 11_000_000) }
  end
end
