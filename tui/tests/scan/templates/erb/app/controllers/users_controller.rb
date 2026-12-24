class UsersController < ApplicationController
  def show
    @bio = params[:bio]
    @tagline = "<em>new</em>"
  end
end
