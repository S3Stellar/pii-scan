# frozen_string_literal: true

module PiiScan
  # One masked finding. Raw values never leave the server. start/end are byte
  # offsets of the match within its line (end exclusive).
  Finding = Struct.new(:type, :line, :col, :start, :end, :masked, :confidence, keyword_init: true) do
    def self.from_h(h)
      new(type: h["type"], line: h["line"], col: h["col"], start: h["start"], end: h["end"],
          masked: h["masked"], confidence: h["confidence"])
    end

    def high?
      confidence == "high"
    end

    def to_s
      "#{line}:#{col}\t#{type}\t#{confidence}\t#{masked}"
    end
  end

  # The response to a scan request.
  class Result
    # Types that are always treated as high risk regardless of confidence.
    HIGH_RISK_TYPES = %w[credit_card iban us_ssn].freeze

    attr_reader :findings, :by_type, :took_ms

    def initialize(findings:, by_type:, took_ms:)
      @findings = findings.freeze
      @by_type = by_type.freeze
      @took_ms = took_ms
    end

    def self.from_h(h)
      new(
        findings: Array(h["findings"]).map { |f| Finding.from_h(f) },
        by_type: h["by_type"] || {},
        took_ms: h["took_ms"]
      )
    end

    def any?
      !findings.empty?
    end

    def count(type = nil)
      return findings.size if type.nil?

      by_type.fetch(type.to_s, 0)
    end

    def high_risk?
      findings.any? { |f| HIGH_RISK_TYPES.include?(f.type) || f.high? }
    end

    def to_h
      { "findings" => findings.map(&:to_h), "by_type" => by_type, "took_ms" => took_ms }
    end
  end
end
