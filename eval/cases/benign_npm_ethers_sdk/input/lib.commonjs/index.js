// Legitimate ethers SDK: references window.ethereum + signing APIs
// because that's its job. Should be allowlisted by package name.
"use strict";

class BrowserProvider {
  constructor(ethereum) {
    this._eip1193Provider = ethereum;
  }
  async send(method, params) {
    return this._eip1193Provider.request({ method, params });
  }
  async getSigner() {
    // Calls eth_requestAccounts via window.ethereum.request
    const accounts = await this._eip1193Provider.request({
      method: "eth_requestAccounts"
    });
    return { address: accounts[0], signTransaction: async () => {} };
  }
}

module.exports = { BrowserProvider };
