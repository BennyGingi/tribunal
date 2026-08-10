CREATE TYPE "public"."enrichment_job_state" AS ENUM('pending', 'running', 'done', 'failed');--> statement-breakpoint
CREATE TYPE "public"."enrichment_status" AS ENUM('ok', 'not_found', 'rate_limited', 'no_key', 'error');--> statement-breakpoint
CREATE TYPE "public"."enrichment_tier" AS ENUM('fixture', 'cache', 'live');--> statement-breakpoint
CREATE TYPE "public"."indicator_type" AS ENUM('ip', 'domain', 'url', 'hash', 'email', 'cve');--> statement-breakpoint
CREATE TYPE "public"."verdict_band" AS ENUM('benign', 'low', 'suspicious', 'malicious');--> statement-breakpoint
CREATE TABLE "enrichment_jobs" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"indicator_id" uuid NOT NULL,
	"source" text NOT NULL,
	"state" "enrichment_job_state" DEFAULT 'pending' NOT NULL,
	"attempts" integer DEFAULT 0 NOT NULL,
	"last_error" text,
	"scheduled_at" timestamp with time zone DEFAULT now() NOT NULL,
	"locked_at" timestamp with time zone,
	"locked_by" text
);
--> statement-breakpoint
CREATE TABLE "enrichments" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"indicator_id" uuid NOT NULL,
	"source" text NOT NULL,
	"status" "enrichment_status" NOT NULL,
	"tier" "enrichment_tier" NOT NULL,
	"normalized" jsonb,
	"raw" jsonb,
	"fetched_at" timestamp with time zone DEFAULT now() NOT NULL,
	"expires_at" timestamp with time zone
);
--> statement-breakpoint
CREATE TABLE "indicators" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"type" "indicator_type" NOT NULL,
	"value" text NOT NULL,
	"canonical_value" text NOT NULL,
	"first_seen" timestamp with time zone DEFAULT now() NOT NULL,
	"last_seen" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "verdicts" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"indicator_id" uuid NOT NULL,
	"score" numeric(5, 4) NOT NULL,
	"band" "verdict_band" NOT NULL,
	"contributions" jsonb NOT NULL,
	"overrides" jsonb DEFAULT '[]'::jsonb NOT NULL,
	"computed_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
ALTER TABLE "enrichment_jobs" ADD CONSTRAINT "enrichment_jobs_indicator_id_indicators_id_fk" FOREIGN KEY ("indicator_id") REFERENCES "public"."indicators"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "enrichments" ADD CONSTRAINT "enrichments_indicator_id_indicators_id_fk" FOREIGN KEY ("indicator_id") REFERENCES "public"."indicators"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "verdicts" ADD CONSTRAINT "verdicts_indicator_id_indicators_id_fk" FOREIGN KEY ("indicator_id") REFERENCES "public"."indicators"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "enrichment_jobs_claim_idx" ON "enrichment_jobs" USING btree ("state","scheduled_at");--> statement-breakpoint
CREATE INDEX "enrichment_jobs_indicator_idx" ON "enrichment_jobs" USING btree ("indicator_id");--> statement-breakpoint
CREATE UNIQUE INDEX "enrichments_indicator_source_key" ON "enrichments" USING btree ("indicator_id","source");--> statement-breakpoint
CREATE UNIQUE INDEX "indicators_type_canonical_key" ON "indicators" USING btree ("type","canonical_value");--> statement-breakpoint
CREATE UNIQUE INDEX "verdicts_indicator_key" ON "verdicts" USING btree ("indicator_id");