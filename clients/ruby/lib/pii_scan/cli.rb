# frozen_string_literal: true

require "json"
require "optparse"
require "stringio"

module PiiScan
  # Command-line front end used by exe/pii-scan-rb. Returns an exit status
  # instead of calling exit so it can be tested in-process.
  class CLI
    def initialize(stdin: $stdin, stdout: $stdout, stderr: $stderr)
      @stdin = stdin
      @stdout = stdout
      @stderr = stderr
    end

    def run(argv)
      opts = { url: ENV.fetch("PII_SCAN_URL", "http://localhost:8080"), types: nil, json: false, fail: false }
      parser = OptionParser.new do |o|
        o.banner = "usage: pii-scan-rb [--url URL] [--types a,b] [--json] [--fail] FILE...|-"
        o.on("--url URL", "pii-scan server (default $PII_SCAN_URL or http://localhost:8080)") { |v| opts[:url] = v }
        o.on("--types LIST", "comma-separated detector types to keep") { |v| opts[:types] = v.split(",").map(&:strip) }
        o.on("--json", "print JSON instead of text") { opts[:json] = true }
        o.on("--fail", "exit 1 when anything is found (pre-commit / CI gate)") { opts[:fail] = true }
        o.on("-h", "--help") do
          @stdout.puts o
          return 0
        end
      end
      files = parser.parse(argv)
      if files.empty?
        @stderr.puts parser.banner
        return 2
      end
      if opts[:types] && !(unknown = opts[:types] - Client::TYPES).empty?
        @stderr.puts "pii-scan-rb: unknown type(s) #{unknown.join(', ')}"
        return 2
      end

      client = Client.new(base_url: opts[:url])
      report = files.map { |f| [f, scan_one(client, f, opts[:types])] }
      total = report.sum { |_, r| r.count }

      if opts[:json]
        @stdout.puts JSON.pretty_generate(report.to_h { |f, r| [f, r.to_h] })
      else
        report.each do |f, r|
          r.findings.each { |fd| @stdout.puts "#{f}:#{fd}" }
        end
        @stderr.puts "#{files.size} file(s), #{total} finding(s)"
      end
      opts[:fail] && total.positive? ? 1 : 0
    rescue OptionParser::ParseError => e
      @stderr.puts "pii-scan-rb: #{e.message}"
      2
    rescue Error, SystemCallError => e
      @stderr.puts "pii-scan-rb: #{e.message}"
      2
    end

    private

    def scan_one(client, file, types)
      result = if file == "-"
                 client.scan_io(StringIO.new(@stdin.read))
               else
                 client.scan_file(file)
               end
      return result unless types

      kept = result.findings.select { |f| types.include?(f.type) }
      Result.new(findings: kept, by_type: kept.group_by(&:type).transform_values(&:size), took_ms: result.took_ms)
    end
  end
end
