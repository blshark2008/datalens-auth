import {beginTwoFactorSetupController} from './begin-two-factor-setup';
import {confirmTwoFactorSetupController} from './confirm-two-factor-setup';
import {logoutController} from './logout';
import {refreshController} from './refresh';
import {signinController} from './signin';
import {signupController} from './signup';
import {verifyTwoFactorController} from './verify-two-factor';

export default {
    signupController,
    logoutController,
    refreshController,
    signinController,
    verifyTwoFactorController,
    beginTwoFactorSetupController,
    confirmTwoFactorSetupController,
};
