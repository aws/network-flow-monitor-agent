#!/bin/bash

set -o errexit
set -o pipefail
set -o nounset
set -o xtrace

# Auto-detect cgroupv2 path from host mount. Cgroupv2 is default since kubernetes 1.25 (covers all NFM supported versions)
# So it must be readily available on the host.
if [[ $(stat -fc %T /host-cgroup 2>/dev/null) == "cgroup2fs" ]]; then
    CGROUP_PATH="/host-cgroup"
elif [[ $(stat -fc %T /host-cgroup/unified 2>/dev/null) == "cgroup2fs" ]]; then
    CGROUP_PATH="/host-cgroup/unified"
else
    echo "ERROR: No cgroupv2 filesystem found at /sys/fs/cgroup or /sys/fs/cgroup/unified."
    exit 1
fi

echo "Using cgroup path: $CGROUP_PATH"
cd /usr/local/bin

# Get local region based on locally available EC2 metadata
IMDS_TOKEN=`curl -s -X PUT "http://169.254.169.254/latest/api/token" -H "X-aws-ec2-metadata-token-ttl-seconds: 600"`
echo "Successfully retrieved IMDS Token"
region=`curl -s -H "X-aws-ec2-metadata-token: $IMDS_TOKEN" http://169.254.169.254/latest/meta-data/placement/region`
if [[ -z $region ]]; then
    echo -e "IMDSv2 failed, not running in an ec2 instance, exiting"
    exit 1
fi

# Use custom endpoint if provided, otherwise use default
if [[ -n "${CUSTOM_INGESTION_ENDPOINT:-}" ]]; then
    endpoint="$CUSTOM_INGESTION_ENDPOINT"
else
    endpoint="https://networkflowmonitorreports.$region.api.aws/publish"
fi

# Configure OpenMetrics arguments
OPEN_METRICS_ARGS=()
if [[ "${OPEN_METRICS:-}" == "on" ]]; then
    OPEN_METRICS_ARGS+=("--open-metrics" "on")
    if [[ -n "${OPEN_METRICS_PORT:-}" ]]; then
        OPEN_METRICS_ARGS+=("--open-metrics-port" "$OPEN_METRICS_PORT")
    fi
    if [[ -n "${OPEN_METRICS_ADDRESS:-}" ]]; then
        OPEN_METRICS_ARGS+=("--open-metrics-address" "$OPEN_METRICS_ADDRESS")
    fi
fi

# Publishing parameters
PUBLISHING_ARGS=()
if [[ "${DISABLE_PUBLISHING:-false}" == "true" ]]; then
    PUBLISHING_ARGS+=("-p" "off")
fi

# Configure logging flow report contents to stdout
if [[ "${LOG_REPORTS:-}" == "on" ]]; then
    PUBLISHING_ARGS+=("--log-reports" "on")
fi

# Per-pod DNS lookup capture
DNS_ARGS=()
if [[ "${DNS_CAPTURE:-}" == "on" ]]; then
    DNS_ARGS+=("--dns-capture" "on")
    if [[ -n "${DNS_RINGBUF_MB:-}" ]]; then
        DNS_ARGS+=("--dns-ringbuf-mb" "$DNS_RINGBUF_MB")
    fi
    if [[ -n "${DNS_SUCCESS_DETAIL:-}" ]]; then
        DNS_ARGS+=("--dns-success-detail" "$DNS_SUCCESS_DETAIL")
    fi
fi

# Log the OTLP payload sent to the endpoint, for debugging
if [[ "${LOG_OTLP_REPORTS:-}" == "on" ]]; then
    PUBLISHING_ARGS+=("--log-otlp-reports" "on")
fi

# Amazon Managed Prometheus integration
if [[ -n "${AMP_WORKSPACE_ID:-}" ]]; then
    PUBLISHING_ARGS+=("--prometheus-workspace-id" "${AMP_WORKSPACE_ID}")
fi

echo -e "Starting NetworkFlowMonitorAgent with:\n\tcgroup:${CGROUP_PATH}\n\tendpoint:${endpoint}\n\topen metrics config: ${OPEN_METRICS_ARGS[*]}\n\tpublishing: ${DISABLE_PUBLISHING:-false}\n\tdns: ${DNS_ARGS[*]}"
./nfm-agent --cgroup "$CGROUP_PATH" --endpoint-region "${region}" --endpoint "${endpoint}" -k on -n on "${OPEN_METRICS_ARGS[@]}" "${PUBLISHING_ARGS[@]}" "${DNS_ARGS[@]}"
echo "Terminating NetworkFlowMonitorAgent"