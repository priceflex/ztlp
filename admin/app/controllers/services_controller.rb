# frozen_string_literal: true

# Slice 9b sub-slice 2: Services directory — read side (spec Slice 9).
# Index across the zone's gateways; show = page or drawer fragment (X-Drawer: 1,
# same contract as users/groups show). No Publisher calls: the rendered policy
# is computed locally with Ztlp::PolicyRenderer; publishing it is the operator's
# job at gateway deploy time (the page says so).
#
# Slice 9b sub-slice 3: new/create + edit/update. Name is immutable after
# create (it drives the gateway's service name and the ztlp name
# <name>.<zone> — a rename would leave the old service live on the gateway).
# Every action is scoped to the zone's gateways (cross-zone ids 404 on
# edit/update; a gateway pick from another zone fails create). Creating or
# editing a service publishes NOTHING to the NS: the rendered policy is a
# gateway-side artifact deployed by the operator at gateway restart.
class ServicesController < ApplicationController
  before_action :require_operator, only: %i[new create edit update enable disable install_script check_gateway expected_key reserve_key]
  # HW-3: disabling a service takes it off the gateway's allow-list (access change) -> require
  # fresh WebAuthn user presence within 5 minutes (transparent no-op when the admin has no
  # credentials and webauthn_required is false).
  before_action :require_fresh_user_presence, only: %i[disable]

  APP_FIELDS = %i[backend protocol min_assurance description].freeze

  def index
    @apps = @zone.gateways.includes(services: %i[policy_rules]).flat_map(&:services)
  end

  def show
    @service = Service
                     .where(id: params[:id])
                     .where(gateway_id: @zone.gateways.select(:id))
                     .includes(gateway: :zone, policy_rules: [])
                     .first
    raise ActiveRecord::RecordNotFound, "service" if @service.nil?

    load_rule_subjects
    render :show, layout: false if request.headers["X-Drawer"] == "1"
  end

  # Add Service (slice 4): one form for a new service + its gateway. `?existing=1` keeps the older
  # form that adds a service to a gateway that already exists.
  def new
    if params[:existing].present?
      @gateways = @zone.gateways.order(:name)
      @service = Service.new
      return render :new_existing
    end

    @setup = ServiceSetup.new
    load_setup_pickers
  end

  def create
    return create_from_setup if params.key?(:setup)

    gateway = scoped_gateway(params.require(:service)[:gateway_id]) # missing -> 400, not 500
    if gateway.nil?
      @gateways = @zone.gateways.order(:name)
      @service = Service.new(service_params)
      @service.errors.add(:base, "Pick a gateway from this zone.")
      return render :new_existing, status: :unprocessable_content
    end

    @service = gateway.services.build(service_params)
    if @service.save
      audit!("service.create", target: @service,
                                details: { gateway: @service.gateway.name, name: @service.name })
      redirect_to service_path(@service), notice: "Service #{@service.name} created. Deploy the rendered policy and restart the gateway to make it live."
    else
      @gateways = @zone.gateways.order(:name)
      render :new_existing, status: :unprocessable_content
    end
  end

  def edit
    @service = zone_service
    @gateways = @zone.gateways.order(:name)
  end

  def update
    @service = zone_service
    # Name and gateway are immutable after create: the name drives the
    # gateway's service entry and the ztlp name; moving gateways would leave
    # the old gateway's policy still allowing the (now missing) service.
    attrs = service_params.except(:name, :gateway_id)
    if attrs[:gateway_attributes].present?
      attrs[:gateway_attributes] = attrs[:gateway_attributes].merge(id: @service.gateway_id)
    end
    if @service.update(attrs)
      # Turning sign-in headers on for the first time needs a secret for the gateway and the app.
      @service.gateway.rotate_header_secret! if @service.gateway.inject_headers && @service.gateway.header_secret_ct.blank?
      audit!("service.update", target: @service, details: { name: @service.name,
                                                            gateway: @service.gateway.saved_changes.keys - %w[updated_at header_secret_ct] })
      redirect_to service_path(@service), notice: "Service #{@service.name} updated. Deploy the rendered policy and restart the gateway to make it live."
    else
      @gateways = @zone.gateways.order(:name)
      render :edit, status: :unprocessable_content
    end
  end

  # Slice 9b sub-slice 5: enable/disable. The rendered policy only lists
  # enabled services as [[services]] (PolicyRenderer), so disabling is how
  # an operator takes a service off the gateway's allow-list without deleting
  # its rules. No NS publish: the operator deploys the rendered policy and
  # restarts the gateway for the change to take effect (the redirect says so).
  # Toggling to the current state is a no-op (no audit row).
  def enable
    set_enabled(true)
  end

  def disable
    set_enabled(false)
  end

  INSTALL_WINDOW = 30.minutes
  GATEWAY_TOKEN_TTL = 24.hours # gateway tokens in the install script (docs/PLAN-gateway-tokens.md 4a)

  # The gateway install script (slice 5). It carries the zone relay secret and the header secret, so
  # it is rendered straight into this POST response (no-store), operators only, audited without
  # values; viewable for INSTALL_WINDOW after the first show, then only via Regenerate (which
  # rotates the header secret: the app must get the new one too).
  def install_script
    @service = zone_service
    gw = @service.gateway
    missing = Ztlp::GatewayInstall.missing(gw)
    if missing.any?
      return redirect_to service_path(@service), alert: "No install script yet: #{missing.to_sentence}."
    end

    @regenerated = params[:regenerate] == "1"
    if gw.install_shown_at && gw.install_shown_at < INSTALL_WINDOW.ago && !@regenerated
      return redirect_to service_path(@service),
                         alert: "The install script was shown at #{gw.install_shown_at.utc.strftime('%Y-%m-%d %H:%M UTC')} " \
                                "and is no longer viewable. Use Regenerate to show it again (it rotates the header secret)."
    end

    # SEC-25/SEC-29: run the NS-key capability preflight BEFORE any writes
    # (header-secret rotation, install_shown_at). A refusal must not leave
    # the panel with a rotated secret the running gateway never sees.
    Ztlp::GatewayInstall.verify_ns_key_support!(gw)
    # SEC-122: same preflight for the --header-hmac-secret-file flag gate.
    Ztlp::GatewayInstall.verify_header_secret_file_support!(gw)

    gw.rotate_header_secret! if gw.inject_headers && (@regenerated || gw.header_secret_ct.blank?)
    gw.update!(install_shown_at: Time.current) if @regenerated || gw.install_shown_at.nil?
    gateway_token, token_ref = mint_gateway_token(gw) if Ztlp::GatewayInstall.gateway_enroll?(gw)
    @gateway_token_minted = gateway_token.present?
    @script = Ztlp::GatewayInstall.script(gw, relay_secret: gw.zone.relay_secret_ct, header_secret: gw.header_secret_ct,
                                              gateway_token: gateway_token)
    # Only a token that made it into a rendered script becomes the gateway's latest reference.
    record_gateway_token!(gw, token_ref) if token_ref
    @app_env = gw.inject_headers ? Ztlp::GatewayInstall.app_env(gw, header_secret: gw.header_secret_ct) : nil
    @expires_at = gw.install_shown_at + INSTALL_WINDOW
    audit!(@regenerated ? "gateway.install_regenerated" : "gateway.install_shown", target: gw,
           details: { fqdn: gw.ns_name, header_secret_rotated: @regenerated && gw.inject_headers })
    response.headers["Cache-Control"] = "no-store"
    render :install_script
  rescue Ztlp::GatewayInstall::Unsafe, Ztlp::TokenMinter::InvalidField => e
    redirect_to service_path(@service), alert: "Cannot build the install script: #{e.message}."
  end

  # Backup path for the name reservation (docs/PLAN-gateway-tokens.md 4b): the operator pastes the
  # gateway's Ed25519 public key (the install script prints it) and the service page shows the exact
  # `ztlp-bootstrap --allow-gateway` command. The panel never runs it. The key is public.
  def expected_key
    @service = zone_service
    gw = @service.gateway
    key = params[:expected_key_hex].to_s.strip.downcase
    unless key.match?(/\A\h{64}\z/)
      return redirect_to service_path(@service), alert: "The gateway key must be 64 hex characters (ed25519_public_key in its identity.json)."
    end

    gw.update!(expected_key_hex: key)
    audit!("gateway.expected_key", target: gw, details: { fqdn: gw.ns_name, key_prefix: key[0, 12] })
    # The page hides the command once the name is reserved (status may have changed since the form opened).
    notice = if gw.reservation_key_hex.present?
      "Gateway key saved. The name is already reserved for key #{gw.reservation_key_hex[0, 12]}...: " \
        "compare it with the key you pasted."
    else
      "Gateway key saved. Run the command under Name reservation on the name server box."
    end
    redirect_to service_path(@service), notice: notice
  end

  # GW-KEY-1: reserve (or replace) the gateway's name reservation directly from the panel —
  # the `ztlp-bootstrap --allow-gateway` path without the SSH. The KEY record is published over
  # the signed wire register with the zone authority seed (Ztlp::Publisher.publish_gateway_key!),
  # the same NS path every other publication uses. Same 64-hex validation and audit-prefix rule
  # as expected_key (the key is public; only its first 12 chars are audited).
  #
  # GW-KEY-1 fixes:
  # - The format-valid key is saved as expected_key_hex BEFORE publishing, so a refused or
  #   unreachable publish still leaves the key on the row: the collapsible
  #   `ztlp-bootstrap --allow-gateway` fallback stays immediately available.
  # - The replace guard consults the LIVE NS reservation (not just the cached column): when
  #   the NS holds a different key and replace is unchecked, the cache is refreshed and the
  #   operator is asked to confirm. A lookup that fails (no admin secret, transport error)
  #   degrades to the cached value — the page never breaks on an unreachable NS.
  def reserve_key
    @service = zone_service
    gw = @service.gateway
    key = params[:gateway_key].to_s.strip.downcase
    unless key.match?(/\A\h{64}\z/)
      return redirect_to service_path(@service),
                          alert: "The gateway key must be 64 hex characters (ed25519_public_key in its identity.json)."
    end

    # Fix: persist the validated key first so the bootstrap fallback survives a failed publish.
    gw.update!(expected_key_hex: key)
    replace = params[:replace] == "1"
    live = live_reservation_key_hex(gw)
    # live: hex string = the NS holds that key; "" = the NS list succeeded and holds NO KEY
    # record (authoritative: nothing to confirm); nil = lookup unavailable/failed (fall back
    # to the cached column).
    existing = case live
    when nil then gw.reservation_key_hex.presence
    when "" then nil
    else live.presence || nil
    end
    if existing.present? && existing != key && !replace
      gw.update!(reservation_key_hex: existing) # keep the page telling the truth
      return redirect_to service_path(@service),
                          alert: "#{gw.ns_name} is already reserved for key #{existing[0, 12]}... " \
                                 "Check the 'Replace existing key' box to overwrite it (the old gateway loses its name)."
    end

    # Publish: the row claims reserved only once the NS accepted the KEY. The in-memory
    # assignment feeds Publisher.publish_gateway_key! (which reads reservation_key_hex);
    # on refusal the redirect discards it, so the DB stays unreserved (expected_key_hex
    # above is the persisted fallback).
    gw.reservation_key_hex = key
    begin
      Ztlp::Publisher.publish_gateway_key!(gw)
    rescue Ztlp::NsClient::NsError => e
      return redirect_to service_path(@service), alert: "The name server refused the reservation (#{e.reason}). " \
                                                        "A name already reserved for another key can only be replaced by that key or on the name server. " \
                                                        "The key you pasted is saved: the bootstrap fallback under Name reservation still works."
    end
    gw.update!(reservation_checked_at: Time.current)

    details = { fqdn: gw.ns_name, key_prefix: key[0, 12] }
    details[:old_key_prefix] = existing[0, 12] if existing.present? && existing != key
    audit!("service.reserve_gateway_key", target: gw, details: details)
    notice = if existing.present? && existing != key
      "Replaced the reservation for #{gw.ns_name}: it now belongs to key #{key[0, 12]}... " \
        "Restart the gateway with the new identity so it re-publishes its own KEY and SVC records."
    else
      "Reserved #{gw.ns_name} for key #{key[0, 12]}... on the name server. " \
        "Install the gateway with this key and it will publish its records."
    end
    redirect_to service_path(@service), notice: notice
  end

  # The key the NS currently holds at the gateway's name (live, not the cached column):
  # - a 64-hex string: the NS holds that key at the name
  # - "": the NS list succeeded and holds NO KEY record (authoritative "not reserved")
  # - nil: the lookup is unavailable or failed (no NS admin secret / transport error) —
  #   callers then fall back to the cached value.
  # Reuses the same admin-API KEY listing as Check now (Ztlp::ServiceRegistrar.key_lookup).
  def live_reservation_key_hex(gw)
    rec = Ztlp::ServiceRegistrar.key_lookup(gw.ns_name, gw.zone)
    return nil if rec == :not_configured
    return "" if rec.nil? # a successful list with no record at the name
    (rec[:data] || {})["public_key"].to_s.strip.downcase
  rescue StandardError => e
    # NsClient::NsError, transport errors (SystemCallError/IOError/Timeout::Error/SocketError),
    # or anything else the lookup throws: the guard degrades to the cached column.
    Rails.logger.warn("reserve_key #{gw.ns_name}: live KEY lookup failed (#{e.class})")
    nil
  end

  def check_gateway
    @service = zone_service
    gw = @service.gateway
    result = Ztlp::GatewayStatus.check!(gw)
    audit!("gateway.check", target: gw, details: { fqdn: gw.ns_name, result: result.to_s })
    message = case result
    when :online then [ :notice, "#{gw.ns_name} is on the name server: online." ]
    when :not_found then [ :alert, "#{gw.ns_name} is not on the name server yet. Run the install script on the box, then check again." ]
    else [ :alert, "This zone has no name server admin secret in the panel, so it cannot check." ]
    end
    redirect_to service_path(@service), message[0] => message[1]
  rescue Ztlp::NsClient::NsError, SystemCallError, IOError, Timeout::Error => e
    redirect_to service_path(@service), alert: "Could not reach the name server (#{e.class.name.demodulize}). Try again."
  end

  private

  # A single-use gateway token bound to the gateway's name, minted on every render of the install script
  # (first show and Regenerate). Only its fingerprint is stored and audited, never the token.
  # Returns [uri, ref]; nothing is recorded until record_gateway_token! (after the script rendered).
  def mint_gateway_token(gw)
    nonce = SecureRandom.random_bytes(16)
    bin = Ztlp::TokenMinter.mint(gw.zone, bound_name: gw.ns_name, max_uses: 1, expires_at: GATEWAY_TOKEN_TTL.from_now,
                                          ns_key_hex: gw.zone.ns_pubkey_hex.presence, nonce: nonce)
    [ Ztlp::TokenMinter.to_uri(bin), Enrollment.token_ref_for(nonce) ]
  end

  def record_gateway_token!(gw, ref)
    gw.update!(gateway_token_ref: ref, gateway_token_minted_at: Time.current)
    audit!("gateway.token_minted", target: gw, details: { fqdn: gw.ns_name, token_ref: ref })
  end

  def create_from_setup
    @setup = ServiceSetup.new(setup_params)
    if @setup.save
      svc = @setup.service
      session[:zone_id] = svc.gateway.zone_id
      audit!("service.setup", target: svc, details: {
               fqdn: svc.ztlp_name, gateway: svc.gateway.name, backend: svc.backend, protocol: svc.protocol,
               inject_headers: svc.gateway.inject_headers, bind_port: svc.gateway.bind_port,
               access: @setup.access, rules: svc.policy_rules.count
             })
      redirect_to service_path(svc), notice: "#{svc.ztlp_name} created (planned). Install its gateway with the script below."
    else
      load_setup_pickers
      render :new, status: :unprocessable_content
    end
  end

  def load_setup_pickers
    @zone_groups = @zone.groups.order(:name).limit(500)
    @zone_devices = @zone.devices.where.not(status: "revoked").order(:name).limit(500)
  end

  def setup_params
    # F-6: permit the new group suggestion fields (opt-in only, never auto-created)
    params.require(:setup).permit(*ServiceSetup.attribute_names.map(&:to_sym), new_group_names: [])
  end

  # One shared toggle so enable/disable can't drift apart. A no-op toggle
  # (already in the requested state) writes no audit row and just re-renders.
  def set_enabled(want)
    @service = zone_service
    if @service.enabled != want
      @service.update!(enabled: want)
      audit!(want ? "service.enable" : "service.disable", target: @service,
            details: { name: @service.name, enabled: want })
      redirect_to service_path(@service),
                  notice: "Service #{@service.name} #{want ? 'enabled' : 'disabled'}. " \
                          "Deploy the rendered policy and restart the gateway to make it live."
    else
      redirect_to service_path(@service),
                  notice: "Service #{@service.name} is already #{want ? 'enabled' : 'disabled'}."
    end
  end

  # The show/edit/update target, scoped to the zone's gateways (cross-zone id
  # -> 404, same as show).
  def zone_service
    @service ||= Service
                      .where(id: params[:id])
                      .where(gateway_id: @zone.gateways.select(:id))
                      .includes(gateway: :zone)
                      .first
    raise ActiveRecord::RecordNotFound, "service" if @service.nil?

    @service
  end

  # The rule form's subject picker (sub-slice 4) lists rows in THIS zone.
  def load_rule_subjects
    @zone_users = @zone.users.order(:display_name).limit(500)
    @zone_devices = @zone.devices.order(:name).limit(500)
    @zone_groups = @zone.groups.order(:name).limit(500)
  end


  # A gateway the form may target must belong to THIS zone; an unknown id or a
  # foreign-zone gateway is not a persistence target.
  def scoped_gateway(gateway_id)
    @zone.gateways.find_by(id: gateway_id)
  end

  GATEWAY_FIELDS = %i[host_note bind_port max_sessions punch inject_headers policy_file ns_server relay_addr
                      image_tag subject_map_text].freeze

  def service_params
    params.require(:service).permit(:gateway_id, :name, *APP_FIELDS, gateway_attributes: GATEWAY_FIELDS)
  end
end
