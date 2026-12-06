# Connecting device measurements to the patient’s health record

## Equipment used by a care organization

A hospital, clinic, veterinary practice or emergency service can assign its equipment to the individual receiving care. For example, a nurse can associate the hospital’s monitor with a patient’s health index so the readings taken during that assignment reach the right record. A veterinarian or veterinary assistant can do the same for an animal. The index records when the assignment starts and ends so it can route readings according to when they were taken. The device platform can send a notification with a link to a collection of readings, or it can include the collection when the delivery is authorized.

The organization authorizes staff to perform these assignments as part of care. The Gateway should verify an active professional credential, an eligible role, the verified organization’s authority over the specific device and the selected individual. This workflow should cover physicians, nurses, nursing assistants, veterinarians, veterinary assistants and paramedics where their role permits it. Other occupations should be enabled through the same role policy when their duties include assigning the equipment. An administrative role such as medical secretary does not itself establish that authority.

The professional who assigns the organization’s equipment should be able to view the readings produced during that specific assignment as part of the care workflow. This access is limited to that patient, the device and the assignment interval. Access to the rest of the health record or to readings from other equipment follows the controller’s grant. A nurse stopping a monitor assignment ends the routing of subsequent measurements to that patient. The health index keeps the readings already taken and retains the assignment dates.

## Accessing measurements held by Laika

Laika keeps measurements in its existing platform and serves them through its API. An animal’s health index can receive a link to a collection held by Laika. When someone opens the link from veterinary software, Laika checks their permission before returning the data. The notification can also include the collection itself when the controller has authorized delivery to that recipient.

When an owner or controller signs in with Google, Laika verifies the Google ID token and checks which animal records the linked Laika account can access. A verified email can help establish the link during account setup. Subsequent sign-ins use Google’s stable account identifier, `sub`. Google verifies who signed in, and Laika decides which animal records the account can access. [Google ID token verification](https://developers.google.com/identity/gsi/web/guides/verify-google-id-token)

When an authorized caregiver or veterinarian requests the data, their application presents a Smart Access Token from the animal’s index provider. Laika’s backend, registered as a client of its tenant organization, asks its Gateway to verify the token through the Clearing House. Before delivering the measurements, Laika checks that the signed verification result is active and that the grant covers the animal, the measurements requested and the permitted purpose. The professional credential establishes the veterinarian’s role. The controller’s grant determines which measurements held by Laika they may read. [Gateway verification contract](../src/routes/api.ts#L859)

## Gateway implementation status

The current Professional Gateway flow rechecks patient consent for assignment and disassociation as well as for device readings. In that flow, matching a phone number or email connects a controller’s grant to the verified professional it names. The organization-equipment workflow above is the target policy. It requires separate verified authority for managing the organization’s own equipment and access scoped to the assignment’s readings. See [the current device authorization check](../src/services/PatientDeviceAssociationAuthorization.ts) and [the provider verification wiring](../src/server.ts).

The device catalogue can record the operating organization as `ownerOrganizationDid`. This is a separate identity from the patient’s index provider and the system sending measurements. A lookup by operating organization returns only equipment explicitly registered to it.
