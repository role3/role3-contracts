// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

contract AccessManager {
    struct Role {
        mapping(address => bool) members;
        mapping(address => bool) admins;
    }

    struct Target {
        mapping(bytes4 selector => bytes32 roleId) allowedRoles;
    }

    struct ScheduleOperation {
        bool exists;
        uint256 executeAfter;
    }

    mapping(bytes32 => Role) private _roles; // roleId => Role
    mapping(address => mapping(bytes4 => mapping(bytes32 => uint256)) _permissions; // contract => selector => roleId => delay time (1 if allowed immediately)

    bytes32 public constant ADMIN_ROLE = bytes32(0); // Admin can manage everything

    constructor(address initialAdmin) {
        _grantRole(initialAdmin, ADMIN_ROLE);
    }

    modifier onlyRole(bytes32 roleId) {
        require(hasRole(msg.sender, roleId), "AccessManager: Access denied");
        _;
    }

    function _isAdminRole(address account, bytes32 roleId) internal view returns (bool) {
        return _roles[roleId].admins[account] || hasRole(account, ADMIN_ROLE);
    }

    function _grantRole(address account, bytes32 roleId) internal {
        _roles[roleId].members[account] = true;
    }

    function grantRole(address account, bytes32 roleId) public {
        require(_isAdminRole(msg.sender, roleId), "AccessManager: Cannot grant role");
        _grantRole(account, roleId);
    }

    function revokeRole(address account, bytes32 roleId) public {
        require(_isAdminRole(msg.sender, roleId), "AccessManager: Cannot revoke role");
        _roles[roleId].members[account] = false;
    }

    function setRoleAdmin(address account, bytes32 roleId, bool isAdmin) public onlyRole(ADMIN_ROLE) {
        _roles[roleId].admins[account] = isAdmin;
    }

    function setPermission(
        address targetContract,
        bytes4 selector,
        bytes32 roleId,
        uint256 delayTime
    ) public onlyRole(ADMIN_ROLE) {
        _permissions[targetContract][selector][roleId] = delayTime;
    }

    function clearPermission(
        address targetContract,
        bytes4 selector,
        bytes32 roleId
    ) public onlyRole(ADMIN_ROLE) {
        delete _permissions[targetContract][selector][roleId];
    }

    function getPermission(
        address targetContract,
        bytes4 selector,
        bytes32 roleId
    ) public view returns (uint256) {
        return _permissions[targetContract][selector][roleId];
    }

    function hasRole(address account, bytes32 roleId) public view returns (bool) {
        return _roles[roleId].members[account];
    }
}
