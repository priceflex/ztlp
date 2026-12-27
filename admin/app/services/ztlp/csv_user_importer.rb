# frozen_string_literal: true

require "csv"

module Ztlp
  # ADM-2B: CSV bulk user import (preview + commit).
  #
  # CSV columns: username,display_name,email,role,groups (groups semicolon-separated).
  # Every row is validated before anything is written; the first bad row rejects
  # the whole import (no partial writes). Dry-run (preview) creates nothing;
  # commit creates the users + group memberships and enqueues RepublishNsJob for
  # the zone (async, never synchronous NS writes).
  #
  # CSV formula injection: a cell starting with = + - @ (or tab/CR) is rejected —
  # spreadsheet applications would otherwise execute it as a formula.
  class CsvUserImporter
    MAX_ROWS = 500
    HEADER = %w[username display_name email role groups].freeze
    FORMULA_PREFIXES = [ "=", "+", "-", "@", "\t", "\r" ].freeze

    Result = Struct.new(:rows, :row_errors, :errors, keyword_init: true) do
      def valid? = errors.empty? && row_errors.empty?
    end

    attr_reader :zone, :csv_text, :commit

    def initialize(zone:, csv_text:, commit: false)
      @zone = zone
      @csv_text = csv_text.to_s
      @commit = commit
    end

    # Parse + validate. Returns a Result; call #commit! on a valid result to write.
    def call
      rows, row_errors, errors = parse_and_validate
      Result.new(rows: rows, row_errors: row_errors, errors: errors)
    end

    # Commit a previously parsed result. Only valid when the result is valid
    # and commit: was passed to the constructor.
    #
    # Returns true when commit + enqueue succeeded.
    # Returns :enqueue_failed when the users were committed but the publication
    # job could not be queued (the controller warns; the periodic job republishes).
    # Raises when the transaction itself fails (nothing was imported).
    def commit!(result = call)
      raise ArgumentError, "cannot commit an invalid import" unless result.valid?
      raise ArgumentError, "not a commit import" unless commit

      created = []
      User.transaction do
        result.rows.each do |row|
          user = zone.users.create!(
            username: row[:username],
            display_name: row[:display_name],
            email: row[:email],
            role: row[:role],
            status: "invited"
          )
          row[:groups].each do |group_name|
            group = zone.groups.find_by(name: group_name)
            user.groups << group if group
          end
          created << user
        end
      end

      # Enqueue failures are the only thing that should be swallowed here:
      # a failed transaction above must propagate so the controller cannot
      # record a success audit for an import that wrote nothing.
      begin
        RepublishNsJob.perform_later(zone_id: zone.id)
      rescue StandardError
        :enqueue_failed
      else
        true
      end
    end

    private

    def parse_and_validate
      return [ [], [], [ "CSV is empty" ] ] if csv_text.strip.empty?

      table = CSV.parse(csv_text, headers: true)
      return [ [], [], [ "CSV header must be: #{HEADER.join(',')}" ] ] unless valid_header?(table)

      rows = table.map.with_index(2) { |r, i| [ i, row_from(r) ] }
      return [ [], [], [ "CSV has more than #{MAX_ROWS} rows (max #{MAX_ROWS})" ] ] if rows.size > MAX_ROWS

      seen_usernames = {}
      row_errors = []
      parsed_rows = []

      rows.each do |line_no, row|
        errs = validate_row(row, seen_usernames, line_no)
        row_errors.concat(errs)
        parsed_rows << row if errs.empty?
        seen_usernames[row[:username]] = true if row[:username].present?
      end

      [ parsed_rows, row_errors, [] ]
    rescue CSV::MalformedCSVError => e
      [ [], [], [ "Malformed CSV: #{e.message}" ] ]
    end

    def valid_header?(table)
      # Normalize the ACTUAL headers (strip + nil-safe) so `row_from` reads by
      # the normalized names too — otherwise accepted-but-untrimmed header cells
      # (" email ") silently lose their column values, and a nil header cell
      # would raise on strip.
      @normalized_headers = table.headers.map { |h| h.to_s.strip }
      @normalized_headers == HEADER
    end

    def row_from(csv_row)
      # Read by the NORMALIZED header names (set in valid_header?), so a header
      # written " email " still maps to the email column instead of reading nil.
      {
        username: csv_row[header_index("username")].to_s.strip,
        display_name: csv_row[header_index("display_name")].to_s.strip,
        email: csv_row[header_index("email")].to_s.strip.presence,
        role: csv_row[header_index("role")].to_s.strip.presence || "user",
        groups: csv_row[header_index("groups")].to_s.split(";").map(&:strip).reject(&:empty?),
        # Preserve raw values for formula injection check (before stripping)
        _raw_username: csv_row[header_index("username")].to_s,
        _raw_display_name: csv_row[header_index("display_name")].to_s,
        _raw_email: csv_row[header_index("email")].to_s
      }
    end

    # Position of a canonical column in the normalized header list.
    def header_index(name) = @normalized_headers.index(name)

    def validate_row(row, seen_usernames, line_no)
      errs = []
      errs << "line #{line_no}: username is required" if row[:username].blank?
      if row[:username].present? && !row[:username].match?(Admin::USERNAME)
        errs << "line #{line_no}: username must be a lowercase DNS label"
      end
      if row[:username].present? && row[:username].length > 63
        errs << "line #{line_no}: username must be at most 63 characters"
      end
      if row[:display_name].present? && row[:display_name].length > 255
        errs << "line #{line_no}: display name must be at most 255 characters"
      end
      if row[:username].present? && zone&.name.present?
        ns_name = "#{row[:username]}.users.#{zone.name}"
        if ns_name.length > User::NS_NAME_MAX
          errs << "line #{line_no}: ns_name exceeds #{User::NS_NAME_MAX} characters"
        end
      end
      if row[:username].present? && seen_usernames[row[:username]]
        errs << "line #{line_no}: duplicate username '#{row[:username]}' in CSV"
      end
      if row[:username].present? && zone.users.exists?(username: row[:username])
        errs << "line #{line_no}: username '#{row[:username]}' already exists in this zone"
      end
      unless User::ROLES.include?(row[:role])
        errs << "line #{line_no}: role must be one of #{User::ROLES.join(', ')}"
      end
      if row[:email].present? && !row[:email].match?(URI::MailTo::EMAIL_REGEXP)
        errs << "line #{line_no}: email is not a valid address"
      end

      # Check formula injection on the ORIGINAL values (before stripping)
      [ row[:_raw_username], row[:_raw_display_name], row[:_raw_email] ].each do |field|
        next if field.blank?

        errs << "line #{line_no}: #{field} starts with a formula character (CSV injection risk)" if formula?(field)
      end

      row[:groups].each do |group_name|
        unless zone.groups.exists?(name: group_name)
          errs << "line #{line_no}: group '#{group_name}' does not exist in this zone"
        end
      end

      errs
    end

    def formula?(value)
      FORMULA_PREFIXES.any? { |p| value.start_with?(p) }
    end
  end
end
