# frozen_string_literal: true

require "json"
require "net/http"
require "uri"

module PiiScan
  # HTTP client for the pii-scan service (`pii-scan serve`).
  #
  #   client = PiiScan::Client.new(base_url: "http://localhost:8080")
  #   result = client.scan("card 4111 1111 1111 1111")
  #   result.high_risk? # => true
  class Client
    TYPES = %w[credit_card iban us_ssn email israeli_id phone ipv4].freeze
    CONFIDENCES = %w[medium high].freeze
    RETRYABLE = [
      Errno::ECONNREFUSED, Errno::ECONNRESET, Errno::EHOSTUNREACH, Errno::EPIPE,
      Net::OpenTimeout, Net::ReadTimeout, EOFError, SocketError, IOError
    ].freeze

    attr_reader :base_url

    def initialize(base_url: ENV.fetch("PII_SCAN_URL", "http://localhost:8080"), timeout: 10, retries: 2, backoff: 0.2)
      @base_url = base_url.to_s.chomp("/")
      @uri = URI(@base_url)
      @timeout = timeout
      @retries = retries
      @backoff = backoff
    end

    # Scans a string. Returns a PiiScan::Result.
    def scan(text, types: nil, min_confidence: nil)
      payload = { "text" => text.to_s }
      payload["types"] = validate_types(types) if types
      payload["min_confidence"] = validate_confidence(min_confidence) if min_confidence
      req = Net::HTTP::Post.new(path("/v1/scan"), "Content-Type" => "application/json")
      req.body = JSON.generate(payload)
      Result.from_h(parse(request(req)))
    end

    # Streams an IO (file, socket, StringIO) as a raw text body, so large
    # inputs are not loaded into memory. Detector filters are not available on
    # this endpoint form; filter the result instead.
    def scan_io(io)
      req = Net::HTTP::Post.new(path("/v1/scan"), "Content-Type" => "text/plain")
      req.body_stream = io
      if io.respond_to?(:size) && io.size
        req.content_length = io.size
      else
        req["Transfer-Encoding"] = "chunked"
      end
      # A body can only be resent if the IO can rewind (files, StringIO);
      # pipes such as $stdin get a single attempt.
      seekable = begin
        io.respond_to?(:pos) && io.pos && io.respond_to?(:rewind)
      rescue IOError, SystemCallError
        false
      end
      Result.from_h(parse(request(req, retries: seekable ? @retries : 0, rewind: io)))
    end

    # Scans a file on disk by streaming it.
    def scan_file(file_path)
      File.open(file_path, "rb") { |f| scan_io(f) }
    end

    # True when GET /healthz answers 200.
    def healthy?
      request(Net::HTTP::Get.new(path("/healthz")), retries: 0)
      true
    rescue Error
      false
    end

    private

    def path(p)
      prefix = @uri.path.to_s.chomp("/")
      "#{prefix}#{p}"
    end

    def validate_types(types)
      list = Array(types).map(&:to_s)
      unknown = list - TYPES
      raise ArgumentError, "unknown type(s) #{unknown.join(', ')}; valid: #{TYPES.join(', ')}" unless unknown.empty?

      list
    end

    def validate_confidence(c)
      c = c.to_s
      raise ArgumentError, "min_confidence must be one of #{CONFIDENCES.join(', ')}" unless CONFIDENCES.include?(c)

      c
    end

    # Sends a request, retrying with exponential backoff on connection errors
    # and 5xx responses. 4xx responses are never retried.
    def request(req, retries: @retries, rewind: nil)
      attempt = 0
      begin
        attempt += 1
        rewind.rewind if rewind && attempt > 1 && rewind.respond_to?(:rewind)
        res = http.request(req)
        status = res.code.to_i
        return res if status.between?(200, 299)
        raise TooLarge.new(status, res.body) if status == 413
        raise HTTPError.new(status, res.body) if status < 500

        raise RetryableStatus.new(status, res.body)
      rescue RetryableStatus, *RETRYABLE => e
        if attempt <= retries
          sleep(@backoff * (2**(attempt - 1)))
          retry
        end
        raise HTTPError.new(e.status, e.body) if e.is_a?(RetryableStatus)

        raise ConnectionError, "cannot reach pii-scan at #{@base_url}: #{e.class}: #{e.message}"
      end
    end

    def http
      h = Net::HTTP.new(@uri.host, @uri.port)
      h.use_ssl = @uri.scheme == "https"
      h.open_timeout = @timeout
      h.read_timeout = @timeout
      h.write_timeout = @timeout if h.respond_to?(:write_timeout=)
      h
    end

    def parse(res)
      JSON.parse(res.body)
    rescue JSON::ParserError => e
      raise Error, "invalid JSON from pii-scan: #{e.message}"
    end

    # Internal marker for 5xx responses that should be retried.
    class RetryableStatus < HTTPError; end
    private_constant :RetryableStatus
  end
end
