# frozen_string_literal: true

# Scrub personal data from log lines before they leave the host.
#
# Rails: config.logger = ActiveSupport::Logger.new($stdout, formatter: PiiScrubbingFormatter.new)
# Plain Ruby: Logger.new($stdout, formatter: PiiScrubbingFormatter.new)
#
# Each message is scanned once; findings are replaced by their masked form
# using the column positions pii-scan returns. If the scanner is down the line
# is withheld rather than shipped unscrubbed (fail closed).
require "logger"
require "pii_scan"

class PiiScrubbingFormatter < Logger::Formatter
  def initialize(client: PiiScan::Client.new(timeout: 1, retries: 0))
    super()
    @client = client
  end

  def call(severity, time, progname, msg)
    super(severity, time, progname, scrub(msg2str(msg)))
  end

  def scrub(line)
    single = line.tr("\n", " ")
    result = @client.scan(single)
    # Offsets are bytes; replace from the right so earlier offsets stay valid.
    result.findings.sort_by { |f| -f.start }.each do |f|
      single = single.byteslice(0, f.start) + f.masked + single.byteslice(f.end..)
    end
    single
  rescue PiiScan::Error
    "[log line withheld: pii-scan unavailable]"
  end
end

if $PROGRAM_NAME == __FILE__
  logger = Logger.new($stdout, formatter: PiiScrubbingFormatter.new)
  logger.info("charged card 4111 1111 1111 1111 for dana@example.com")
end
