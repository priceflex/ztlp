# frozen_string_literal: true

# Every 30 minutes: look up each Rust gateway's SVC record and mark it online / stale
# (Ztlp::GatewayStatus). NS records are fetched per zone — ONE SVC list + ONE KEY list per
# zone per run (2 calls regardless of gateway count; B-1: 13 gateways in one zone used to
# fire 26 requests into the NS metrics accept loop's per-IP burst cap, so gateways 11-13
# were never status-checked). A zone whose list fails does not stop the others; the first
# error is re-raised at the end so the job still fails visibly.
class GatewayStatusJob < ApplicationJob
  queue_as :default

  # Transport/NS errors one zone's batched list may raise (NsClient.list: the SVC
  # and KEY admin-API requests). Deliberately the SAME set as
  # Ztlp::GatewayStatus::NS_ERRORS — with batching, the zone lists run OUTSIDE
  # record_reservation!'s rescue, so a SocketError from the KEY request (e.g.
  # DNS failure after the SVC list succeeded) would otherwise escape the job
  # before later zones are checked.
  NS_ERRORS = [ Ztlp::NsClient::NsError, SystemCallError, IOError, Timeout::Error, SocketError ].freeze

  # Test seam: the fake NS client the zone batches are fetched with (see
  # gateway_status_batch_test.rb). Production never sets it.
  class_attribute :ns_client, default: Ztlp::NsClient

  def perform
    first_error = nil
    results = {}
    Zone.order(:id).each do |zone|
      next if zone.gateways.where(kind: "rust_listen").none?

      zone_results, error = refresh_zone(zone)
      if error
        first_error ||= error
        zone.gateways.where(kind: "rust_listen").each { |gateway| results[gateway.ns_name] = :error }
      else
        results.merge!(zone_results)
      end
    end
    raise first_error if first_error

    results
  end

  private

  # One zone: batched SVC + KEY lists, then every gateway checked from those records.
  # A zone whose LIST fails returns [ nil, error ] so a bad zone cannot stop the others;
  # per-gateway failures inside a listed zone are contained by check! itself.
  def refresh_zone(zone)
    records = Ztlp::ServiceRegistrar.records_for_gateways(zone, ns_client: ns_client)
    zone_results = {}
    zone.gateways.where(kind: "rust_listen").find_each do |gateway|
      zone_results[gateway.ns_name] =
        Ztlp::GatewayStatus.check!(gateway, ns_client: ns_client, records: records)
    end
    [ zone_results, nil ]
  rescue *NS_ERRORS => e
    [ nil, e ]
  end
end
