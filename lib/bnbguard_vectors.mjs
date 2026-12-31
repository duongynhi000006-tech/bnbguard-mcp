// Deterministic Offline Cryptographic, EIP-7702, EIP-712, Greenfield & Solidity Test Vectors
// Pure Web-Standard JS (zero Node runtime globals or built-ins).
// Provenance: synthetic_calibration_fixture=true, not_live_bsc_mainnet_tx=true.

export const FIXTURE_PROVENANCE = Object.freeze({
  synthetic_calibration_fixture: true,
  not_live_bsc_mainnet_tx: true,
  note: "All vectors are deterministic offline cryptographic unit fixtures for open-source verification; no live mainnet broadcasts or third-party audits are claimed."
});

export const VULNERABLE_BNB_CONTRACT = `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IBEP20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
}

interface IPair {
    function getReserves() external view returns (uint112, uint112, uint32);
}

interface IL2CrossDomainMessenger {
    function xDomainMessageSender() external view returns (address);
}

contract VulnerableBscAgentVault {
    uint256 public constant BLOCKS_PER_DAY = 28800;
    uint256 public constant chainId = 1;
    string public constant DEPLOYER_KEY = "0x1111111111111111111111111111111111111111111111111111111111111111";
    address public owner;
    address[] public recipients;
    IL2CrossDomainMessenger public messenger;

    function adminAction(address target, bytes calldata data) external {
        require(tx.origin == owner, "not owner");
        (bool ok, ) = target.delegatecall(data);
        require(ok, "delegatecall failed");
    }

    function payout(IBEP20 token, address to, uint256 amount) external {
        token.transfer(to, amount);
        token.approve(to, type(uint256).max);
    }

    function withdrawEth(address payable to, uint256 amount) external {
        (bool sent, ) = to.call{value: amount}("");
        require(sent, "send failed");
    }

    function unsafeSwap(IPair pair) external view returns (uint256, uint256) {
        (uint112 r0, uint112 r1, ) = pair.getReserves();
        uint256 amountOutMin = 0;
        uint256 deadline = block.timestamp;
        return (uint256(r0) + uint256(r1) + amountOutMin, deadline);
    }

    function onOpBnbMessage(address L2CrossDomainMessenger) external view returns (address) {
        return L2CrossDomainMessenger;
    }

    function _authorizeUpgrade(address newImpl) internal {}

    function verifySig(bytes32 digest, uint8 v, bytes32 r, bytes32 s) external pure returns (address) {
        return ecrecover(digest, v, r, s);
    }

    function massDistribute() external view returns (uint256 acc) {
        for (uint256 i = 0; i < recipients.length; i++) {
            acc += i;
        }
    }

    function buildKey(string memory a, string memory b) external pure returns (bytes32) {
        return keccak256(abi.encodePacked(a, b));
    }

    function nuke(address payable to) external {
        selfdestruct(to);
    }
}
`;

export const HARDENED_BNB_CONTRACT = `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IBEP20 {
    function safeTransfer(address to, uint256 amount) external;
}

interface IL2CrossDomainMessenger {
    function xDomainMessageSender() external view returns (address);
}

contract HardenedBscAgentVault {
    uint256 public constant TIMELOCK_SECONDS = 86400;
    address public owner;
    address public trustedL1Bridge;
    IL2CrossDomainMessenger public messenger;
    bool private locked;

    modifier onlyOwner() {
        require(msg.sender == owner, "only owner");
        _;
    }

    modifier nonReentrant() {
        require(!locked, "reentrant");
        locked = true;
        _;
        locked = false;
    }

    function payout(IBEP20 token, address to, uint256 amount) external onlyOwner {
        token.safeTransfer(to, amount);
    }

    function withdrawBnb(address payable to, uint256 amount) external onlyOwner nonReentrant {
        (bool sent, ) = to.call{value: amount}("");
        require(sent, "send failed");
    }

    function onOpBnbMessage() external view returns (bool) {
        require(msg.sender == address(messenger), "not messenger");
        require(messenger.xDomainMessageSender() == trustedL1Bridge, "bad L1 sender");
        return true;
    }

    function _authorizeUpgrade(address newImpl) internal onlyOwner {
        require(newImpl != address(0), "zero impl");
    }

    function verifySig(bytes32 digest, uint8 v, bytes32 r, bytes32 s) external pure returns (address) {
        address recovered = ecrecover(digest, v, r, s);
        require(recovered != address(0), "invalid sig");
        return recovered;
    }

    function buildKey(string memory a, string memory b) external pure returns (bytes32) {
        return keccak256(abi.encode(a, b));
    }
}
`;

export const COMMENT_TRAP_BNB_CONTRACT = `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// Comment trap: tx.origin delegatecall selfdestruct ecrecover getReserves()
/* Block comment trap:
   BLOCKS_PER_DAY = 28800;
   chainId = 1;
   amountOutMin = 0;
   deadline = block.timestamp;
   token.approve(spender, type(uint256).max);
   function _authorizeUpgrade(address a) internal {}
   abi.encodePacked(a, b);
   for (uint256 i = 0; i < arr.length; i++) {}
   PRIVATE_KEY = "0x1111111111111111111111111111111111111111111111111111111111111111";
   to.call{value: 1}("");
   L2CrossDomainMessenger
*/
contract CleanBnbHelper {
    uint256 public immutable deployChainId;
    constructor() {
        deployChainId = block.chainid;
    }
    function hashPair(bytes32 a, bytes32 b) external pure returns (bytes32) {
        return keccak256(abi.encode(a, b));
    }
}
`;

export const HARDENED_EIP7702_AUTH = Object.freeze({
  ...FIXTURE_PROVENANCE,
  chainId: 56,
  delegatee: "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
  expectedCodeHash: "0x8a9c4b2e1f0d3a5c7e9b1d3f5a7c9e1b3d5f7a9c1e3b5d7f9a1c3e5b7d9f1a3c",
  nonce: 7,
  spendingCapWei: "1000000000000000000",
  dailyCapWei: "5000000000000000000",
  nowTimestamp: 1798761600,
  validUntil: 1799366400,
  allowedSelectors: ["0xa9059cbb", "0x38ed1739"],
  allowDelegatecall: false,
  signatureS: "0x1b2c3d4e5f60718293a4b5c6d7e8f90112233445566778899aabbccddeeff001"
});

export const VULNERABLE_EIP7702_AUTH = Object.freeze({
  ...FIXTURE_PROVENANCE,
  chainId: 0,
  delegatee: "0x0000000000000000000000000000000000000000",
  expectedCodeHash: "",
  nonce: 0,
  spendingCapWei: "0",
  dailyCapWei: "500000000000000000000",
  nowTimestamp: 1798761600,
  validUntil: 1850000000,
  allowedSelectors: ["0x095ea7b3", "*"],
  allowDelegatecall: true,
  signatureS: "0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140"
});

export const HARDENED_EIP712_BSC = Object.freeze({
  ...FIXTURE_PROVENANCE,
  domain: {
    name: "BNBGuardAgentRouter",
    version: "1",
    chainId: 56,
    verifyingContract: "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"
  },
  message: {
    action: "swapExactTokensForTokens",
    amountIn: "1000000000000000000",
    minOut: "995000000000000000",
    nonce: 12,
    deadline: 1798848000
  },
  nowTimestamp: 1798761600
});

export const VULNERABLE_EIP712_REPLAY = Object.freeze({
  ...FIXTURE_PROVENANCE,
  domain: {
    name: "UnsafeCrossChainPermit",
    version: "1",
    chainId: 0,
    verifyingContract: "0x0000000000000000000000000000000000000000"
  },
  message: {
    action: "transfer",
    deadline: 0
  },
  nowTimestamp: 1798761600
});

export const HARDENED_GREENFIELD_POLICY = Object.freeze({
  ...FIXTURE_PROVENANCE,
  bucketName: "bnb-agent-audit-vault",
  dataClassification: "agent-weights",
  visibility: "VISIBILITY_TYPE_PRIVATE",
  clientSideEncrypted: true,
  secondarySpCount: 6,
  crossChainMirrorEnabled: true,
  mirrorChainId: 56,
  relayFeeBudgetWei: "20000000000000000",
  nowTimestamp: 1798761600,
  expirationTimestamp: 1806537600,
  statements: [
    {
      effect: "EFFECT_ALLOW",
      principalType: "PRINCIPAL_TYPE_GNFD_GROUP",
      resources: ["grn:o::bnb-agent-audit-vault/models/v1.enc"],
      actions: ["ACTION_GET_OBJECT"]
    }
  ],
  pieceHashes: [
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
  ],
  objectNames: ["models/v1.enc", "manifests/integrity.json"]
});

export const VULNERABLE_GREENFIELD_POLICY = Object.freeze({
  ...FIXTURE_PROVENANCE,
  bucketName: "leaked-agent-bucket",
  dataClassification: "agent-weights",
  visibility: "VISIBILITY_TYPE_PUBLIC_READ",
  clientSideEncrypted: false,
  secondarySpCount: 2,
  crossChainMirrorEnabled: true,
  mirrorChainId: 1,
  relayFeeBudgetWei: "0",
  nowTimestamp: 1798761600,
  expirationTimestamp: 0,
  statements: [
    {
      effect: "EFFECT_ALLOW",
      principalType: "PRINCIPAL_TYPE_PUBLIC",
      resources: ["grn:o::*/*"],
      actions: ["ACTION_DELETE_OBJECT", "ACTION_UPDATE_BUCKET_INFO"]
    }
  ],
  pieceHashes: ["not-a-valid-hash"],
  objectNames: ["config/.env", "keys/private_key.pem"]
});

export const BNBGUARD_TEST_VECTORS = Object.freeze([
  {
    id: "VEC-01",
    category: "keccak256",
    description: "Keccak-256 empty string (canonical Ethereum/BSC vector)",
    input: "",
    expected: "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
  },
  {
    id: "VEC-02",
    category: "keccak256",
    description: "Keccak-256 'abc' canonical vector",
    input: "abc",
    expected: "0x4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
  },
  {
    id: "VEC-03",
    category: "abi-selector",
    description: "BEP-20 transfer(address,uint256) 4-byte ABI selector",
    input: "transfer(address,uint256)",
    expected: "0xa9059cbb"
  },
  {
    id: "VEC-04",
    category: "abi-selector",
    description: "BEP-20 approve(address,uint256) 4-byte ABI selector",
    input: "approve(address,uint256)",
    expected: "0x095ea7b3"
  },
  {
    id: "VEC-05",
    category: "eip55",
    description: "Valid EIP-55 mixed-case checksum address passes",
    input: "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
    expectedValid: true
  },
  {
    id: "VEC-06",
    category: "eip55",
    description: "Corrupted EIP-55 mixed-case checksum is rejected",
    input: "0x5aaeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
    expectedValid: false
  },
  {
    id: "VEC-07",
    category: "rlp",
    description: "Canonical RLP encoding of EIP-7702 tuple [56, 20-byte addr, 7]",
    chainId: 56,
    delegatee: "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
    nonce: 7,
    expectedMagic: "0x05"
  },
  {
    id: "VEC-08",
    category: "eip7702",
    description: "Hardened BSC (chainId=56) EIP-7702 autonomous agent auth scores 100",
    fixture: "HARDENED_EIP7702_AUTH",
    expectedOk: true,
    expectedScore: 100
  },
  {
    id: "VEC-09",
    category: "eip7702",
    description: "Vulnerable wildcard chain_id=0 EIP-7702 auth catches AUTH-01..AUTH-06",
    fixture: "VULNERABLE_EIP7702_AUTH",
    expectedOk: false,
    expectedMinFindings: 6
  },
  {
    id: "VEC-10",
    category: "eip7702",
    description: "Non-BNB chainId=1 EIP-7702 auth flags AUTH-07 network mismatch",
    chainId: 1,
    expectedRule: "AUTH-07"
  },
  {
    id: "VEC-11",
    category: "eip712",
    description: "Hardened BSC (chainId=56) EIP-712 domain & digest passes with score 100",
    fixture: "HARDENED_EIP712_BSC",
    expectedOk: true,
    expectedScore: 100
  },
  {
    id: "VEC-12",
    category: "eip712",
    description: "Vulnerable chainId=0 zero-verifyingContract EIP-712 flags EIP712-01,02,04,05",
    fixture: "VULNERABLE_EIP712_REPLAY",
    expectedOk: false,
    expectedMinFindings: 4
  },
  {
    id: "VEC-13",
    category: "eip712",
    description: "BSC (56) vs opBNB (204) EIP-712 domain separators are cryptographically distinct",
    chainA: 56,
    chainB: 204,
    expectedDistinct: true
  },
  {
    id: "VEC-14",
    category: "greenfield",
    description: "Hardened private encrypted Greenfield bucket (6 secondary SPs, BSC mirror) scores 100",
    fixture: "HARDENED_GREENFIELD_POLICY",
    expectedOk: true,
    expectedScore: 100
  },
  {
    id: "VEC-15",
    category: "greenfield",
    description: "Public-read wildcard unencrypted Greenfield bucket flags all 7 GF-01..GF-07 rules",
    fixture: "VULNERABLE_GREENFIELD_POLICY",
    expectedOk: false,
    expectedMinFindings: 7
  },
  {
    id: "VEC-16",
    category: "static-solidity",
    description: "Vulnerable BSC/opBNB contract triggers all 16 rules (BNB-01..BNB-16, score=0)",
    fixture: "VULNERABLE_BNB_CONTRACT",
    expectedFindings: 16,
    expectedScore: 0
  },
  {
    id: "VEC-17",
    category: "static-solidity",
    description: "Hardened BSC/opBNB contract triggers 0 findings (score=100)",
    fixture: "HARDENED_BNB_CONTRACT",
    expectedFindings: 0,
    expectedScore: 100
  },
  {
    id: "VEC-18",
    category: "static-solidity",
    description: "Polyglot // and /* */ comment-trap contract triggers 0 false positives (score=100)",
    fixture: "COMMENT_TRAP_BNB_CONTRACT",
    expectedFindings: 0,
    expectedScore: 100
  }
]);
