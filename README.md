# A Turd - By Claude Code

This service is not fit for production - or any useful purpose, other than to demonstrate why Claude Code 
cannot be trusted without some serious babysitting.

# What am I trying to do?

I'm trying to build a simple service that handles RBAC for Supabase. It's a medium complexity project that supports
multiple, heirarchal tenants.

# What did Claude Code do so wrongly?

Two things stand out:

1. It does not layer business logic and data access. Data access and business logic are crammed into the Fastify routes.
2. OpenFGA calls are made within Postgres transactions.

# What do I hope to accomplish?

I'm hoping to learn from Claude Code's mistakes and improve my own code quality. I also hope to learn how to better
use Claude Code to accelerate development - without sacrificing quality.

What do you notice about this project? Are there ways to better use Claude Code?
