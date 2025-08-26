<?php

namespace App\Modules\Auth\Controllers;

use App\Http\Controllers\Controller;
use App\Modules\Auth\Models\User;
use App\Modules\Auth\Requests\LoginRequest;
use App\Modules\Auth\Requests\RegisterRequest;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Validation\ValidationException;

class MobileAuthController extends Controller
{
  use \App\Traits\ApiResponsesTrait;

  /**
   * Register
   */
  public function register(RegisterRequest $request)
  {
    $validatedBody = $request->validated();
    $validatedBody['password'] = Hash::make($validatedBody['password']);

    $user = User::create($validatedBody);

    return $this->successApiResponse("Registered successfully", $user, 201);
  }

  /**
   * Login with rate limiting and improved security
   */
  public function login(LoginRequest $request)
  {
    $credentials = $request->validated();

    // Rate limiting - 5 attempts per minute per IP
    $key = 'login.' . $request->ip();

    if (RateLimiter::tooManyAttempts($key, 5)) {
      $seconds = RateLimiter::availableIn($key);
      return $this->unauthorizedApiResponse(
        "Too many login attempts. Please try again in {$seconds} seconds."
      );
    }

    $user = User::where('email', $credentials['email'])->first();

    if (!$user || !Hash::check($credentials['password'], $user->password)) {
      // Increment rate limiter on failed attempts
      RateLimiter::hit($key, 60); // 60 seconds decay

      return $this->unauthorizedApiResponse('Invalid credentials');
    }
    // Clear rate limiter on successful login
    RateLimiter::clear($key);

    $token = $user->createToken('auth_token')->plainTextToken;

    return $this->successApiResponse("Login successful", [
      'token' => $token,
      'user' => $user->only(['id', 'name', 'email'])
    ], 200);
  }

  /**
   * Logout - revoke current token
   */
  public function logout(Request $request)
  {
    $request->user()->currentAccessToken()->delete();

    return $this->successApiResponse("Logged out successfully", null, 200);
  }

  /**
   * Logout from all devices - revoke all tokens
   */
  public function logoutAll(Request $request)
  {
    $request->user()->tokens()->delete();

    return $this->successApiResponse("Logged out from all devices", null, 200);
  }
}
