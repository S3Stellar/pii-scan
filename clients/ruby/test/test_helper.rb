# frozen_string_literal: true

require "minitest/autorun"
require "socket"
require "json"
require "pii_scan"
require "pii_scan/cli"

# A tiny HTTP server on a random local port. Each test queues the responses
# it wants; the server records every request so tests can assert on them.
class FakeServer
  Request = Struct.new(:method, :path, :headers, :body)

  attr_reader :requests, :port

  def initialize
    @server = TCPServer.new("127.0.0.1", 0)
    @port = @server.addr[1]
    @queue = Queue.new
    @requests = []
    @thread = Thread.new { loop { handle(@server.accept) } }
    @thread.report_on_exception = false
  end

  def url
    "http://127.0.0.1:#{@port}"
  end

  # Queue a response: status, body (String or Hash -> JSON).
  def respond(status, body = "")
    body = JSON.generate(body) if body.is_a?(Hash)
    @queue << [status, body]
    self
  end

  def stop
    @thread.kill
    @server.close
  end

  private

  def handle(sock)
    request_line = sock.gets or return sock.close
    method, path, = request_line.split(" ")
    headers = {}
    while (line = sock.gets) && line != "\r\n"
      k, v = line.split(":", 2)
      headers[k.strip.downcase] = v.strip
    end
    body = read_body(sock, headers)
    @requests << Request.new(method, path, headers, body)
    status, payload = @queue.empty? ? [200, "ok\n"] : @queue.pop
    sock.write("HTTP/1.1 #{status} X\r\nContent-Type: application/json\r\nContent-Length: #{payload.bytesize}\r\nConnection: close\r\n\r\n#{payload}")
  rescue IOError, SystemCallError
    nil
  ensure
    sock&.close
  end

  def read_body(sock, headers)
    if (len = headers["content-length"])
      sock.read(len.to_i)
    elsif headers["transfer-encoding"]&.include?("chunked")
      out = +""
      while (size = sock.gets.to_i(16)).positive?
        out << sock.read(size)
        sock.read(2)
      end
      sock.read(2)
      out
    else
      ""
    end
  end
end

SCAN_OK = {
  "findings" => [
    { "line" => 1, "col" => 6, "type" => "credit_card", "start" => 5, "end" => 24,
      "masked" => "**** **** **** 1111", "confidence" => "high" },
    { "line" => 2, "col" => 1, "type" => "email", "start" => 0, "end" => 16,
      "masked" => "d***@example.com", "confidence" => "high" }
  ],
  "by_type" => { "credit_card" => 1, "email" => 1 },
  "took_ms" => 0.2
}.freeze

EMPTY = { "findings" => [], "by_type" => {}, "took_ms" => 0.1 }.freeze
