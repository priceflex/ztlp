# frozen_string_literal: true

# ADM-2B: CSV bulk user import (preview + commit). Operator-only.
#
# GET  /users/import        the upload form
# POST /users/import        preview (dry-run): parses + validates, creates nothing
# POST /users/import/commit commits a previously parsed import (re-parses the same text)
class ImportsController < ApplicationController
  before_action :require_operator

  # Preview (dry-run): parse + validate the CSV, render the result table.
  def new
    @csv_text = params[:csv_text].to_s
    @result = Ztlp::CsvUserImporter.new(zone: @zone, csv_text: @csv_text, commit: false).call
    @no_rows = @result.rows.empty? && @result.errors.empty?
  end

  # POST /users/import: preview (dry-run) with the CSV text from the form.
  def preview
    @csv_text = params[:csv_text].to_s
    @result = Ztlp::CsvUserImporter.new(zone: @zone, csv_text: @csv_text, commit: false).call
    @no_rows = @result.rows.empty? && @result.errors.empty?
    render :new
  end

  # Commit: parse + validate again, then create the users + group memberships.
  def create
    @csv_text = params[:csv_text].to_s
    importer = Ztlp::CsvUserImporter.new(zone: @zone, csv_text: @csv_text, commit: true)
    @result = importer.call

    if @result.valid?
      created = importer.commit!(@result)
      audit!("user.import", status: "ok", details: { count: created.size, zone: @zone.name })
      redirect_to users_path, notice: "Imported #{created.size} user(s)."
    else
      flash.now[:alert] = "Import rejected: #{(@result.errors + @result.row_errors).join('; ')}"
      render :new, status: :unprocessable_entity
    end
  end
end
