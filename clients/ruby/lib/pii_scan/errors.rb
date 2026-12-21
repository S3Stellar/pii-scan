# frozen_string_literal: true

module PiiScan
  # Base class for every error raised by this gem.
  class Error < StandardError; end

  # The server could not be reached (refused, reset, timed out) after retries.
  class ConnectionError < Error; end

  # The server answered with a non-success HTTP status.
  class HTTPError < Error
    attr_reader :status, :body

    def initialize(status, body)
      @status = status
      @body = body
      super("pii-scan returned HTTP #{status}: #{body.to_s.strip[0, 200]}")
    end
  end

  # The request body exceeded the server limit (HTTP 413).
  class TooLarge < HTTPError; end
end
