package confidential.facade.server;

import vss.secretsharing.VerifiableShare;

public class ExtraConfidentialState {
	private byte[] publicState;
	private VerifiableShare[] shares;

	public ExtraConfidentialState(byte[] publicState, VerifiableShare[] shares) {
		this.publicState = publicState;
		this.shares = shares;
	}

	public byte[] getPublicState() {
		return publicState;
	}

	public VerifiableShare[] getShares() {
		return shares;
	}
}
