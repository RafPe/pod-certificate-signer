package utils

import (
	"bufio"
	"fmt"
	"strconv"
	"strings"
)

// FeatureGateState is the state of one feature gate as the
// kubernetes_feature_enabled metric of a Kubernetes component reports it.
type FeatureGateState int

const (
	// FeatureGateAbsent means the metrics have no sample for the gate. A
	// component of a release that does not define the gate reports no sample.
	FeatureGateAbsent FeatureGateState = iota
	// FeatureGateDisabled means the sample for the gate has the value 0.
	FeatureGateDisabled
	// FeatureGateEnabled means the sample for the gate has the value 1.
	FeatureGateEnabled
)

func (s FeatureGateState) String() string {
	switch s {
	case FeatureGateAbsent:
		return "absent"
	case FeatureGateDisabled:
		return "disabled"
	case FeatureGateEnabled:
		return "enabled"
	default:
		return fmt.Sprintf("FeatureGateState(%d)", int(s))
	}
}

const featureEnabledMetric = "kubernetes_feature_enabled"

// ParseFeatureGateState returns the state of the feature gate name from a
// Prometheus text exposition. It reads the labels of each
// kubernetes_feature_enabled sample in any order. It returns an error for a
// malformed sample of the gate, or for two samples of the gate.
func ParseFeatureGateState(metrics, name string) (FeatureGateState, error) {
	state := FeatureGateAbsent
	found := false
	scanner := bufio.NewScanner(strings.NewReader(metrics))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, featureEnabledMetric+"{") {
			continue
		}
		labels, value, err := parseSample(line[len(featureEnabledMetric):])
		if err != nil {
			return FeatureGateAbsent, fmt.Errorf("parse %q: %w", line, err)
		}
		if labels["name"] != name {
			continue
		}
		if found {
			return FeatureGateAbsent, fmt.Errorf("two %s samples for feature gate %q", featureEnabledMetric, name)
		}
		found = true
		switch value {
		case 0:
			state = FeatureGateDisabled
		case 1:
			state = FeatureGateEnabled
		default:
			return FeatureGateAbsent, fmt.Errorf("feature gate %q has value %v, want 0 or 1", name, value)
		}
	}
	if err := scanner.Err(); err != nil {
		return FeatureGateAbsent, err
	}
	return state, nil
}

// parseSample parses `{k="v",...} value [timestamp]`.
func parseSample(s string) (map[string]string, float64, error) {
	if !strings.HasPrefix(s, "{") {
		return nil, 0, fmt.Errorf("no label set")
	}
	labels := map[string]string{}
	i := 1
	for {
		for i < len(s) && (s[i] == ',' || s[i] == ' ') {
			i++
		}
		if i >= len(s) {
			return nil, 0, fmt.Errorf("unterminated label set")
		}
		if s[i] == '}' {
			i++
			break
		}
		eq := strings.IndexByte(s[i:], '=')
		if eq <= 0 {
			return nil, 0, fmt.Errorf("label without a name or a value")
		}
		key := strings.TrimSpace(s[i : i+eq])
		i += eq + 1
		if i >= len(s) || s[i] != '"' {
			return nil, 0, fmt.Errorf("label %q has no quoted value", key)
		}
		i++
		var value strings.Builder
		closed := false
		for i < len(s) {
			c := s[i]
			if c == '\\' && i+1 < len(s) {
				switch s[i+1] {
				case 'n':
					value.WriteByte('\n')
				default:
					value.WriteByte(s[i+1])
				}
				i += 2
				continue
			}
			if c == '"' {
				closed = true
				i++
				break
			}
			value.WriteByte(c)
			i++
		}
		if !closed {
			return nil, 0, fmt.Errorf("label %q has an unterminated value", key)
		}
		labels[key] = value.String()
	}
	fields := strings.Fields(s[i:])
	if len(fields) == 0 || len(fields) > 2 {
		return nil, 0, fmt.Errorf("want a value and an optional timestamp after the labels")
	}
	value, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return nil, 0, fmt.Errorf("value: %w", err)
	}
	return labels, value, nil
}
