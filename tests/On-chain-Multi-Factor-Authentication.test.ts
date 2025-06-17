import {
  Chain,
  Account,
  types,
  assertEquals,
  beforeEach,
  describe,
  it,
  run
} from '../deps.ts';

const contract = 'On-chain-Multi-Factor-Authentication';

describe('MFA Contract Tests', () => {
  let chain: Chain;
  let accounts: Map<string, Account>;

  beforeEach(() => {
    chain = new Chain();
    accounts = chain.accounts;
  });

  describe('Registration Tests', () => {
    it('successfully registers a new user', () => {
      const deployer = accounts.get('deployer')!;
      const result = chain.callPublic(contract, 'register-user', [types.none()], deployer);
      assertEquals(result.success, true);
    });

    it('fails when registering twice', () => {
      const deployer = accounts.get('deployer')!;
      chain.callPublic(contract, 'register-user', [types.none()], deployer);
      const result = chain.callPublic(contract, 'register-user', [types.none()], deployer);
      assertEquals(result.success, false);
    });
  });

  describe('Authentication Tests', () => {
    it('successfully initiates authentication', () => {
      const deployer = accounts.get('deployer')!;
      chain.callPublic(contract, 'register-user', [types.none()], deployer);
      const result = chain.callPublic(contract, 'initiate-auth', [], deployer);
      assertEquals(result.success, true);
    });

    it('successfully verifies correct code', () => {
      const deployer = accounts.get('deployer')!;
      chain.callPublic(contract, 'register-user', [types.none()], deployer);
      const authResult = chain.callPublic(contract, 'initiate-auth', [], deployer);
      const code = authResult.value;
      const result = chain.callPublic(contract, 'verify-auth-code', [code], deployer);
      assertEquals(result.success, true);
    });

    it('fails after max attempts', () => {
      const deployer = accounts.get('deployer')!;
      chain.callPublic(contract, 'register-user', [types.none()], deployer);
      chain.callPublic(contract, 'initiate-auth', [], deployer);

      // Try wrong code 3 times
      chain.callPublic(contract, 'verify-auth-code', [types.uint(999999)], deployer);
      chain.callPublic(contract, 'verify-auth-code', [types.uint(999999)], deployer);
      const result = chain.callPublic(contract, 'verify-auth-code', [types.uint(999999)], deployer);

      assertEquals(result.success, false);
    });
  });
});