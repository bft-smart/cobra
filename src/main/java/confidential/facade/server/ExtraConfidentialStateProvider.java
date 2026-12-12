package confidential.facade.server;

public interface ExtraConfidentialStateProvider {
	ExtraConfidentialState getExtraConfidentialState(int cid, boolean sendState);
	void installExtraConfidentialState(ExtraConfidentialState extraState);
}
