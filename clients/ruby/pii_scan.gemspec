# frozen_string_literal: true

require_relative "lib/pii_scan/version"

Gem::Specification.new do |spec|
  spec.name = "pii_scan"
  spec.version = PiiScan::VERSION
  spec.authors = ["Naor Farag"]
  spec.summary = "Ruby client for the pii-scan personal-data scanner"
  spec.description = "Zero-dependency client and CLI for pii-scan: find credit cards, IBANs, Israeli IDs, " \
                     "US SSNs, emails, phones and IPv4 addresses in text and files, with masked results only."
  spec.homepage = "https://github.com/S3Stellar/pii-scan/tree/main/clients/ruby"
  spec.license = "MIT"
  spec.required_ruby_version = ">= 3.1"
  spec.metadata = {
    "source_code_uri" => "https://github.com/S3Stellar/pii-scan",
    "rubygems_mfa_required" => "true"
  }
  spec.files = Dir["lib/**/*.rb", "exe/*", "README.md", "LICENSE"]
  spec.bindir = "exe"
  spec.executables = ["pii-scan-rb"]
  spec.require_paths = ["lib"]
end
