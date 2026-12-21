# frozen_string_literal: true

require_relative "pii_scan/version"
require_relative "pii_scan/errors"
require_relative "pii_scan/finding"
require_relative "pii_scan/client"

# Ruby client for the pii-scan service: find personal data (credit cards,
# IBANs, Israeli IDs, US SSNs, emails, phones, IPv4) in text without ever
# receiving the raw values back.
module PiiScan
  # Convenience: PiiScan.scan("text") with a default client.
  def self.scan(text, **opts)
    Client.new.scan(text, **opts)
  end
end
