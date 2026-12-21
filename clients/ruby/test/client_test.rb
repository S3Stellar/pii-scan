# frozen_string_literal: true

require "test_helper"
require "stringio"
require "tempfile"

class ClientTest < Minitest::Test
  def setup
    @server = FakeServer.new
    @client = PiiScan::Client.new(base_url: @server.url, timeout: 2, retries: 2, backoff: 0.01)
  end

  def teardown
    @server.stop
  end

  def test_scan_parses_findings_and_sends_json
    @server.respond(200, SCAN_OK)
    result = @client.scan("card 4111 1111 1111 1111\ndana@example.com", types: %w[credit_card email], min_confidence: "high")

    assert result.any?
    assert result.high_risk?
    assert_equal 2, result.count
    assert_equal 1, result.count(:credit_card)
    assert_equal "**** **** **** 1111", result.findings.first.masked
    assert_kind_of PiiScan::Finding, result.findings.first

    req = @server.requests.last
    assert_equal "POST", req.method
    assert_equal "/v1/scan", req.path
    assert_equal "application/json", req.headers["content-type"]
    sent = JSON.parse(req.body)
    assert_equal %w[credit_card email], sent["types"]
    assert_equal "high", sent["min_confidence"]
  end

  def test_empty_result
    @server.respond(200, EMPTY)
    result = @client.scan("nothing here")
    refute result.any?
    refute result.high_risk?
    assert_equal 0, result.count(:email)
  end

  def test_scan_io_streams_raw_text
    @server.respond(200, SCAN_OK)
    @client.scan_io(StringIO.new("card 4111 1111 1111 1111\n"))
    req = @server.requests.last
    assert_equal "text/plain", req.headers["content-type"]
    assert_equal "card 4111 1111 1111 1111\n", req.body
  end

  def test_scan_file
    @server.respond(200, SCAN_OK)
    Tempfile.create(["pii", ".txt"]) do |f|
      f.write("dana@example.com\n")
      f.flush
      assert @client.scan_file(f.path).any?
    end
    assert_equal "dana@example.com\n", @server.requests.last.body
  end

  def test_retries_5xx_then_succeeds
    @server.respond(500, "boom").respond(503, "busy").respond(200, SCAN_OK)
    assert @client.scan("x").any?
    assert_equal 3, @server.requests.size
  end

  def test_gives_up_after_retries_on_5xx
    3.times { @server.respond(502, "bad gateway") }
    err = assert_raises(PiiScan::HTTPError) { @client.scan("x") }
    assert_equal 502, err.status
    assert_equal 3, @server.requests.size
  end

  def test_4xx_is_not_retried
    @server.respond(400, "unknown field")
    err = assert_raises(PiiScan::HTTPError) { @client.scan("x") }
    assert_equal 400, err.status
    assert_equal 1, @server.requests.size
  end

  def test_413_raises_too_large
    @server.respond(413, "http: request body too large")
    assert_raises(PiiScan::TooLarge) { @client.scan("x") }
    assert_equal 1, @server.requests.size
  end

  def test_connection_refused
    port = TCPServer.open("127.0.0.1", 0) { |s| s.addr[1] } # free port, nothing listening
    client = PiiScan::Client.new(base_url: "http://127.0.0.1:#{port}", retries: 1, backoff: 0.01)
    assert_raises(PiiScan::ConnectionError) { client.scan("x") }
    refute client.healthy?
  end

  def test_healthy
    assert @client.healthy?
    assert_equal "/healthz", @server.requests.last.path
  end

  def test_rejects_unknown_types_and_confidence
    assert_raises(ArgumentError) { @client.scan("x", types: %w[passport]) }
    assert_raises(ArgumentError) { @client.scan("x", min_confidence: "low") }
    assert_empty @server.requests
  end

  def test_invalid_json_raises_error
    @server.respond(200, "<html>")
    assert_raises(PiiScan::Error) { @client.scan("x") }
  end

  def test_base_url_path_prefix
    @server.respond(200, EMPTY)
    PiiScan::Client.new(base_url: "#{@server.url}/pii/").scan("x")
    assert_equal "/pii/v1/scan", @server.requests.last.path
  end
end
