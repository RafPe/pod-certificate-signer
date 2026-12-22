package utils

import "testing"

func TestParseFeatureGateState(t *testing.T) {
	const gate = "PodCertificateMLDSA"
	tests := []struct {
		name    string
		metrics string
		want    FeatureGateState
		wantErr bool
	}{
		{
			name: "enabled, upstream label order",
			metrics: "# HELP kubernetes_feature_enabled [BETA] This metric records the data about the stage and enablement of a k8s feature.\n" +
				"# TYPE kubernetes_feature_enabled gauge\n" +
				`kubernetes_feature_enabled{name="AllAlpha",stage="ALPHA"} 0` + "\n" +
				`kubernetes_feature_enabled{name="PodCertificateMLDSA",stage="BETA"} 1` + "\n",
			want: FeatureGateEnabled,
		},
		{
			name:    "enabled, reversed label order",
			metrics: `kubernetes_feature_enabled{stage="BETA",name="PodCertificateMLDSA"} 1` + "\n",
			want:    FeatureGateEnabled,
		},
		{
			name:    "disabled",
			metrics: `kubernetes_feature_enabled{name="PodCertificateMLDSA",stage="BETA"} 0` + "\n",
			want:    FeatureGateDisabled,
		},
		{
			name: "absent on a release without the gate",
			metrics: `kubernetes_feature_enabled{name="PodCertificateRequest",stage=""} 1` + "\n" +
				`apiserver_request_total{code="200"} 7` + "\n",
			want: FeatureGateAbsent,
		},
		{
			name:    "a gate whose name has the gate as a prefix does not match",
			metrics: `kubernetes_feature_enabled{name="PodCertificateMLDSAExtra",stage="ALPHA"} 1` + "\n",
			want:    FeatureGateAbsent,
		},
		{
			name:    "empty exposition",
			metrics: "",
			want:    FeatureGateAbsent,
		},
		{
			name:    "sample with a timestamp",
			metrics: `kubernetes_feature_enabled{name="PodCertificateMLDSA",stage="BETA"} 1 1766400000000` + "\n",
			want:    FeatureGateEnabled,
		},
		{
			name:    "value other than 0 or 1",
			metrics: `kubernetes_feature_enabled{name="PodCertificateMLDSA",stage="BETA"} 2` + "\n",
			wantErr: true,
		},
		{
			name: "two samples for the gate",
			metrics: `kubernetes_feature_enabled{name="PodCertificateMLDSA",stage="BETA"} 1` + "\n" +
				`kubernetes_feature_enabled{name="PodCertificateMLDSA",stage="GA"} 1` + "\n",
			wantErr: true,
		},
		{
			name:    "malformed label set",
			metrics: `kubernetes_feature_enabled{name="PodCertificateMLDSA 1` + "\n",
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseFeatureGateState(tt.metrics, gate)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("ParseFeatureGateState() = %v, want an error", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseFeatureGateState() error = %v", err)
			}
			if got != tt.want {
				t.Errorf("ParseFeatureGateState() = %v, want %v", got, tt.want)
			}
		})
	}
}
