defmodule AshAuthentication.Strategy.SteamTest do
  @moduledoc false
  use ExUnit.Case, async: true

  alias AshAuthentication.{Info, Strategy}

  describe "Strategy protocol implementation" do
    test "steam strategy can be retrieved from user resource" do
      # This test will fail initially since we haven't implemented the steam strategy yet
      assert {:ok, strategy} = Info.strategy(Example.User, :steam)
      assert strategy.name == :steam
    end

    test "steam strategy has the correct phases" do
      {:ok, strategy} = Info.strategy(Example.User, :steam)

      phases =
        strategy
        |> Strategy.phases()
        |> MapSet.new()

      assert MapSet.equal?(phases, MapSet.new(~w[request callback]a))
    end

    test "steam strategy returns correct actions when registration is enabled" do
      {:ok, strategy} = Info.strategy(Example.User, :steam)
      assert [:register] = Strategy.actions(strategy)
    end

    test "steam strategy uses GET method for both phases" do
      {:ok, strategy} = Info.strategy(Example.User, :steam)

      assert :get = Strategy.method_for_phase(strategy, :request)
      assert :get = Strategy.method_for_phase(strategy, :callback)
    end

    test "steam strategy generates correct routes" do
      {:ok, strategy} = Info.strategy(Example.User, :steam)

      routes =
        strategy
        |> Strategy.routes()
        |> MapSet.new()

      assert MapSet.equal?(
               routes,
               MapSet.new([
                 {"/user/steam", :request},
                 {"/user/steam/callback", :callback}
               ])
             )
    end

    test "steam strategy requires tokens to be enabled" do
      {:ok, strategy} = Info.strategy(Example.User, :steam)

      # Steam strategy should require tokens like OAuth2
      assert Strategy.tokens_required?(strategy) == true
    end
  end
end
