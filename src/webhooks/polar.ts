import { Webhook } from 'svix';
import { Request, Response, NextFunction } from 'express';
// Using lodash for robust type checking. If lodash is not a core dependency,
// a simple `const isString = (value: unknown): value is string => typeof value === 'string';`
// could be used instead to avoid adding a dependency.
import { isString } from 'lodash';

// Environment variable for Svix webhook secret.
// IMPORTANT: In a production environment, ensure this is securely managed
// and not exposed directly in code.
const SVIX_WEBHOOK_SECRET = process.env.POLAR_WEBHOOK_SECRET || '';

// Initial startup check for the webhook secret.
// This is critical for security as webhook verification is paramount.
// Depending on the application's design, failure to provide this secret
// might warrant a fatal error during startup (e.g., `process.exit(1)` or `throw new Error`).
// For a service that handles multiple concerns where webhooks are just one part,
// a strong console.error might be preferred, with runtime checks in the handler.
if (!SVIX_WEBHOOK_SECRET) {
  console.error('POLAR_WEBHOOK_SECRET environment variable is not set. Webhooks received will NOT be verifiable, posing a significant security risk.');
}

/**
 * Middleware to parse the raw request body.
 * Svix webhook signature verification requires the raw request body,
 * *before* any other body parsers (like `express.json()` or `express.urlencoded()`)
 * consume or modify it.
 *
 * This optimized version collects data chunks into an array of Buffers
 * and then concatenates them for efficiency, especially with larger payloads,
 * preventing multiple string reallocations.
 * It also includes error handling for the stream.
 */
export function rawBodyMiddleware(req: Request, res: Response, next: NextFunction): void {
  const chunks: Buffer[] = [];
  req.on('data', chunk => {
    chunks.push(chunk);
  });
  req.on('end', () => {
    (req as any).rawBody = Buffer.concat(chunks).toString('utf8');
    next();
  });
  req.on('error', (err) => {
    // Log stream errors and send a 500 response to prevent the request from hanging.
    console.error('Error in rawBodyMiddleware during data stream processing:', err);
    res.status(500).send('Internal Server Error during raw body parsing');
  });
}

/**
 * Validates if a given string is a well-formed HTTP/HTTPS URL.
 * This function centralizes URL validation to ensure consistency and security
 * across all parts of the application that handle URLs.
 * It restricts allowed protocols to 'http:' and 'https:' for security.
 * @param urlString The value to validate.
 * @returns True if the value is a valid HTTP/HTTPS URL string, false otherwise.
 */
function isValidUrl(urlString: unknown): boolean {
  // Ensure the input is actually a string.
  if (!isString(urlString)) {
    return false;
  }
  try {
    const url = new URL(urlString);
    // Enforce allowed protocols.
    return url.protocol === 'http:' || url.protocol === 'https:';
  } catch (e) {
    // The URL constructor throws an error for malformed or invalid URLs.
    return false;
  }
}

/**
 * Interface for a hypothetical Polar.sh webhook payload.
 * This interface is a minimal representation, focusing on fields relevant
 * to the reported bug (URL validation).
 * Expand this interface to fully match the actual Polar.sh webhook payload structure
 * as needed for full type safety.
 */
interface PolarWebhookPayload {
  id: string;
  type: string;
  data: {
    pledge?: { // 'pledge' object might be optional depending on event type or payload variations.
      id: string;
      issue: {
        url: string; // Critical URL field requiring consistent validation.
        repository?: { // 'repository' might be optional.
          organization?: { // 'organization' might be optional.
            polar_url?: string; // Another potential URL field.
            github_url?: string; // Another potential URL field.
            // Add other organization properties as needed.
          };
          // Add other repository properties as needed.
        };
        // Add other issue properties as needed.
      };
      // Add other pledge properties as needed.
    };
    // Add other top-level event data fields as needed.
  };
  // Other potential top-level payload properties.
}

/**
 * Handler for Polar.sh webhook events.
 * This function is designed for an Express.js environment where:
 * - `rawBodyMiddleware` has populated `req.rawBody` with the raw request body.
 * - `express.json()` (or similar) has parsed the JSON payload into `req.body`.
 *
 * It performs Svix signature verification and then processes the webhook payload,
 * applying consistent URL validation where necessary, addressing the reported bug.
 */
export async function handlePolarWebhook(req: Request, res: Response): Promise<void> {
  const rawBody = (req as any).rawBody; // The raw body is essential for Svix verification.
  const headers = req.headers;

  // 1. Svix Signature Verification (Adhering to Svix Standard Webhooks)
  // Extract Svix-specific headers. They might be undefined if not present.
  const svixId = headers['svix-id'] as string | undefined;
  const svixTimestamp = headers['svix-timestamp'] as string | undefined;
  const svixSignature = headers['svix-signature'] as string | undefined;

  // Crucial check: all Svix headers must be present for verification.
  if (!svixId || !svixTimestamp || !svixSignature) {
    console.warn(`Webhook request rejected: Missing one or more Svix headers (svix-id, svix-timestamp, svix-signature). Headers received: ${JSON.stringify(headers)}`);
    res.status(400).send('Missing Svix headers');
    return;
  }

  // Runtime check for the secret. Even if it was logged at startup,
  // it's a critical error if it's missing when a webhook arrives.
  if (!SVIX_WEBHOOK_SECRET) {
    console.error('Webhook secret (POLAR_WEBHOOK_SECRET) is not configured. Cannot verify incoming webhook signature. This is a critical configuration failure.');
    res.status(500).send('Webhook secret not configured');
    return;
  }

  const wh = new Webhook(SVIX_WEBHOOK_SECRET);
  let msg: PolarWebhookPayload;
  try {
    // Verify the webhook signature using the raw body and Svix headers.
    msg = wh.verify(rawBody, {
      'svix-id': svixId,
      'svix-timestamp': svixTimestamp,
      'svix-signature': svixSignature,
    }) as PolarWebhookPayload;
  } catch (err: any) {
    // Log verification failures (e.g., invalid signature, timestamp issues).
    console.warn('Webhook signature verification failed:', err.message);
    res.status(401).send('Webhook signature verification failed');
    return;
  }

  // 2. Process Webhook Payload and Consistently Validate URLs
  // The payload (msg) is now verified and trusted. Proceed with business logic.
  switch (msg.type) {
    case 'issue.pledge.created':
    case 'issue.pledge.updated':
    case 'issue.pledge.disputed':
      // Ensure the 'pledge' data object exists for these event types.
      if (msg.data.pledge) {
        const { pledge } = msg.data;

        // Validate the primary 'issue.url' field consistently.
        if (!isValidUrl(pledge.issue.url)) {
          console.warn(`Invalid 'issue.url' received for pledge ID ${pledge.id}: "${pledge.issue.url}". Skipping URL-dependent processing for this specific URL.`);
          // Business logic decision:
          // - If this URL is absolutely critical, consider `res.status(400).send('Invalid URL in payload'); return;`
          // - Otherwise, log a warning and proceed, perhaps disabling features that rely on this URL.
          //   For this example, we log and continue.
        } else {
          // The URL is valid; proceed with processing (e.g., fetch, store, display).
          // Example: processValidIssueUrl(pledge.issue.url);
        }

        // Validate organization URLs if they are present in the payload.
        if (pledge.issue.repository?.organization) {
          const org = pledge.issue.repository.organization;

          if (org.polar_url) { // Check for existence before validation.
            if (!isValidUrl(org.polar_url)) {
              console.warn(`Invalid 'organization.polar_url' received for pledge ID ${pledge.id}: "${org.polar_url}".`);
            } else {
              // Valid 'org.polar_url', proceed with usage.
            }
          }

          if (org.github_url) { // Check for existence before validation.
            if (!isValidUrl(org.github_url)) {
              console.warn(`Invalid 'organization.github_url' received for pledge ID ${pledge.id}: "${org.github_url}".`);
            } else {
              // Valid 'org.github_url', proceed with usage.
            }
          }
        }
        // Add more specific processing logic for pledge events here as needed.
      } else {
        console.warn(`Webhook event type '${msg.type}' received but 'data.pledge' object is unexpectedly missing for webhook ID ${msg.id}.`);
      }
      break;

    // Extend this switch statement to handle other Polar.sh webhook event types.
    // Ensure all URL fields in other event types also use `isValidUrl` for consistency.
    // Example:
    // case 'issue.created':
    //   if (msg.data.issue?.url && !isValidUrl(msg.data.issue.url)) { ... }
    //   break;

    default:
      // For webhook event types that are not explicitly handled, log as informational.
      console.info(`Received unhandled Polar.sh webhook event type: '${msg.type}' for webhook ID ${msg.id}. Acknowledging receipt.`);
  }

  // Always acknowledge successful receipt and processing of the webhook to Svix/Polar.sh.
  // This prevents retries from the webhook sender.
  res.status(200).send('OK');
}